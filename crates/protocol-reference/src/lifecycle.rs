use std::collections::BTreeMap;

use crate::codec::ProtocolError;

pub const TARGET_CUT_AND_CHOOSE_BITS: u32 = 128;
pub const THETA: u32 = 2;
pub const DELTA_HUNDREDTHS: u32 = 49;
pub const FINAL_K: u8 = 182;
pub const MAX_SESSIONS_PER_KEY_GROUP: u32 = 5;
pub const MAX_N_BY_RESOURCE: u32 = 65;
pub const N_BY_SEQUENCE: [u32; 5] = [22, 33, 44, 54, 65];

/// Fixed implementation table for the rounded growth function in the paper.
/// The proof's counter starts at two after its initial increment, so business
/// sequence one corresponds to paper counter two.
pub fn n_for_sequence(sequence: u32) -> Result<u32, LifecycleError> {
    if sequence == 0 {
        return Err(LifecycleError::InvalidSequence);
    }
    if let Some(n) = N_BY_SEQUENCE.get(sequence as usize - 1) {
        debug_assert!(*n <= MAX_N_BY_RESOURCE);
        return Ok(*n);
    }

    // Compute the diagnostic value for the first rejected attempt. Production
    // allocation uses the exact table above and never rounds on a client.
    let proof_counter = sequence + 1;
    let required_n = (6.0_f64 * 6.0_f64.ln() * f64::from(proof_counter)).ceil() as u32;
    Err(LifecycleError::ResourceCapExceeded {
        required_n,
        limit: MAX_N_BY_RESOURCE,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleError {
    InvalidSequence,
    ResourceCapExceeded { required_n: u32, limit: u32 },
    NoActiveGroup,
    ActiveGroupExhausted,
    NoReadyStandby,
    UnknownGroup,
    UnknownReservation,
    ReservationMismatch,
    InvalidGroupStatus,
    KeyGenerationInProgress,
    VerificationKeysStillRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupStatus {
    ReadyStandby,
    Active,
    Draining,
    VerificationOnly,
}

#[derive(Debug)]
pub struct KeyGroup {
    id: u64,
    status: GroupStatus,
    allocated_sequences: u32,
    in_flight: u32,
    private_key_present: bool,
    public_keys_present: bool,
}

impl KeyGroup {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn status(&self) -> GroupStatus {
        self.status
    }

    pub fn allocated_sequences(&self) -> u32 {
        self.allocated_sequences
    }

    pub fn in_flight(&self) -> u32 {
        self.in_flight
    }

    pub fn private_key_present(&self) -> bool {
        self.private_key_present
    }

    pub fn public_keys_present(&self) -> bool {
        self.public_keys_present
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reservation {
    pub group_id: u64,
    pub sequence: u32,
    pub proof_counter: u32,
    pub n: u32,
    pub session_id: u64,
}

#[derive(Debug)]
struct PendingGeneration {
    group_id: u64,
    generated_layers: u32,
}

#[derive(Debug)]
pub struct KeyLifecycle {
    next_group_id: u64,
    next_session_id: u64,
    groups: Vec<KeyGroup>,
    active: Option<u64>,
    standby: Option<u64>,
    pending_generation: Option<PendingGeneration>,
    reservations: BTreeMap<u64, Reservation>,
}

impl KeyLifecycle {
    /// Starts with two complete groups: one active and one standby.
    pub fn bootstrap(first_group_id: u64) -> Result<Self, LifecycleError> {
        let second = first_group_id
            .checked_add(1)
            .ok_or(LifecycleError::InvalidSequence)?;
        Ok(Self {
            next_group_id: second + 1,
            next_session_id: 1,
            groups: vec![
                Self::new_group(first_group_id, GroupStatus::Active),
                Self::new_group(second, GroupStatus::ReadyStandby),
            ],
            active: Some(first_group_id),
            standby: Some(second),
            pending_generation: None,
            reservations: BTreeMap::new(),
        })
    }

    fn new_group(id: u64, status: GroupStatus) -> KeyGroup {
        KeyGroup {
            id,
            status,
            allocated_sequences: 0,
            in_flight: 0,
            private_key_present: true,
            public_keys_present: true,
        }
    }

    pub fn active_group_id(&self) -> Option<u64> {
        self.active
    }

    pub fn standby_group_id(&self) -> Option<u64> {
        self.standby
    }

    pub fn pending_generated_layers(&self) -> u32 {
        self.pending_generation
            .as_ref()
            .map_or(0, |pending| pending.generated_layers)
    }

    pub fn group(&self, id: u64) -> Option<&KeyGroup> {
        self.groups.iter().find(|group| group.id == id)
    }

    pub fn reserve_session(&mut self) -> Result<Reservation, LifecycleError> {
        let standby_id = self.standby.ok_or(LifecycleError::NoReadyStandby)?;
        let standby = self
            .groups
            .iter()
            .find(|group| group.id == standby_id)
            .ok_or(LifecycleError::UnknownGroup)?;
        if standby.status != GroupStatus::ReadyStandby
            || !standby.private_key_present
            || !standby.public_keys_present
        {
            return Err(LifecycleError::NoReadyStandby);
        }
        let active_id = self.active.ok_or(LifecycleError::NoActiveGroup)?;
        let group = self
            .groups
            .iter_mut()
            .find(|group| group.id == active_id)
            .ok_or(LifecycleError::UnknownGroup)?;
        if group.status != GroupStatus::Active || !group.private_key_present {
            return Err(LifecycleError::InvalidGroupStatus);
        }
        if group.allocated_sequences >= MAX_SESSIONS_PER_KEY_GROUP {
            return Err(LifecycleError::ActiveGroupExhausted);
        }

        let sequence = group.allocated_sequences + 1;
        let n = n_for_sequence(sequence)?;
        group.allocated_sequences = sequence;
        group.in_flight += 1;
        let session_id = self.next_session_id;
        self.next_session_id += 1;
        let reservation = Reservation {
            group_id: active_id,
            sequence,
            proof_counter: sequence + 1,
            n,
            session_id,
        };
        self.reservations.insert(session_id, reservation);
        Ok(reservation)
    }

    /// A retry of the same session returns its existing reservation; this
    /// method never allocates a sequence or increments in-flight work.
    pub fn retry_session(&self, reservation: &Reservation) -> Result<Reservation, LifecycleError> {
        let stored = self
            .reservations
            .get(&reservation.session_id)
            .ok_or(LifecycleError::UnknownReservation)?;
        if stored != reservation {
            return Err(LifecycleError::ReservationMismatch);
        }
        Ok(*stored)
    }

    /// Success, failure and cancellation all terminate the reservation. Only
    /// in-flight work changes; the sequence remains permanently allocated.
    pub fn finish_session(&mut self, reservation: &Reservation) -> Result<(), LifecycleError> {
        let stored = self
            .reservations
            .get(&reservation.session_id)
            .ok_or(LifecycleError::UnknownReservation)?;
        if stored != reservation {
            return Err(LifecycleError::ReservationMismatch);
        }
        let group = self
            .groups
            .iter()
            .find(|group| group.id == reservation.group_id)
            .ok_or(LifecycleError::UnknownGroup)?;
        group
            .in_flight
            .checked_sub(1)
            .ok_or(LifecycleError::InvalidGroupStatus)?;
        self.reservations.remove(&reservation.session_id);
        let group = self
            .groups
            .iter_mut()
            .find(|group| group.id == reservation.group_id)
            .ok_or(LifecycleError::UnknownGroup)?;
        group.in_flight -= 1;
        if group.status == GroupStatus::Draining && group.in_flight == 0 {
            group.status = GroupStatus::VerificationOnly;
            group.private_key_present = false;
        }
        Ok(())
    }

    /// The standby must be complete and already trusted by verification.
    /// Existing sessions of the old group remain able to use its private key.
    pub fn rotate(&mut self) -> Result<u64, LifecycleError> {
        let standby_id = self.standby.ok_or(LifecycleError::NoReadyStandby)?;
        let active_id = self.active.ok_or(LifecycleError::NoActiveGroup)?;
        let standby_index = self
            .groups
            .iter()
            .position(|group| group.id == standby_id)
            .ok_or(LifecycleError::UnknownGroup)?;
        if self.groups[standby_index].status != GroupStatus::ReadyStandby
            || !self.groups[standby_index].private_key_present
        {
            return Err(LifecycleError::NoReadyStandby);
        }
        let active_index = self
            .groups
            .iter()
            .position(|group| group.id == active_id)
            .ok_or(LifecycleError::UnknownGroup)?;

        self.groups[standby_index].status = GroupStatus::Active;
        self.groups[active_index].status = GroupStatus::Draining;
        if self.groups[active_index].in_flight == 0 {
            self.groups[active_index].status = GroupStatus::VerificationOnly;
            self.groups[active_index].private_key_present = false;
        }
        self.active = Some(standby_id);
        self.standby = None;

        let next_group_id = self.next_group_id;
        self.next_group_id += 1;
        self.pending_generation = Some(PendingGeneration {
            group_id: next_group_id,
            generated_layers: 0,
        });
        Ok(active_id)
    }

    /// Advances the reserved replenishment channel by at most one key layer.
    /// A partial group is never exposed as standby.
    pub fn advance_key_generation(&mut self) -> u32 {
        let (generated_layers, completed_group) = {
            let Some(pending) = self.pending_generation.as_mut() else {
                return 0;
            };
            pending.generated_layers += 1;
            let completed =
                (pending.generated_layers == u32::from(FINAL_K)).then_some(pending.group_id);
            (pending.generated_layers, completed)
        };
        if let Some(id) = completed_group {
            self.groups
                .push(Self::new_group(id, GroupStatus::ReadyStandby));
            self.standby = Some(id);
            self.pending_generation = None;
        }
        generated_layers
    }

    /// A process crash discards partial in-memory keys. No sequence was
    /// exposed for the unfinished standby group.
    pub fn discard_partial_generation(&mut self, replacement_group_id: u64) {
        self.pending_generation = None;
        self.next_group_id = replacement_group_id;
        self.pending_generation = Some(PendingGeneration {
            group_id: replacement_group_id,
            generated_layers: 0,
        });
    }

    /// Backup recovery invalidates every group that could still sign. Old
    /// public keys remain available for verifying already issued tickets.
    pub fn after_backup_restore(&mut self, fresh_group_id: u64) -> Result<(), LifecycleError> {
        for group in &mut self.groups {
            group.private_key_present = false;
            group.in_flight = 0;
            if group.public_keys_present {
                group.status = GroupStatus::VerificationOnly;
            }
        }
        self.reservations.clear();
        self.active = None;
        self.standby = None;
        self.pending_generation = Some(PendingGeneration {
            group_id: fresh_group_id,
            generated_layers: 0,
        });
        self.next_group_id = fresh_group_id + 1;
        Ok(())
    }

    /// A freshly generated recovery group becomes active only after all K
    /// layers exist. There is no old active group to drain.
    pub fn activate_recovery_group(&mut self) -> Result<u64, LifecycleError> {
        if self.active.is_some() {
            return Err(LifecycleError::InvalidGroupStatus);
        }
        let id = self.standby.ok_or(LifecycleError::NoReadyStandby)?;
        let group = self
            .groups
            .iter_mut()
            .find(|group| group.id == id)
            .ok_or(LifecycleError::UnknownGroup)?;
        if group.status != GroupStatus::ReadyStandby {
            return Err(LifecycleError::NoReadyStandby);
        }
        group.status = GroupStatus::Active;
        self.active = Some(id);
        self.standby = None;
        let next_group_id = self.next_group_id;
        self.next_group_id += 1;
        self.pending_generation = Some(PendingGeneration {
            group_id: next_group_id,
            generated_layers: 0,
        });
        Ok(id)
    }

    /// Verification keys are removed only after the operator confirms that
    /// no ticket accepted under this group can remain valid.
    pub fn retire_verification_keys(&mut self, group_id: u64) -> Result<(), LifecycleError> {
        let group = self
            .groups
            .iter_mut()
            .find(|group| group.id == group_id)
            .ok_or(LifecycleError::UnknownGroup)?;
        if group.status != GroupStatus::VerificationOnly || group.in_flight != 0 {
            return Err(LifecycleError::VerificationKeysStillRequired);
        }
        group.public_keys_present = false;
        Ok(())
    }
}

pub fn production_parameters() -> Result<(), ProtocolError> {
    validate_production_parameters(
        FINAL_K,
        MAX_SESSIONS_PER_KEY_GROUP,
        MAX_N_BY_RESOURCE,
        N_BY_SEQUENCE,
        DELTA_HUNDREDTHS,
        THETA,
        TARGET_CUT_AND_CHOOSE_BITS,
    )
}

fn validate_production_parameters(
    k: u8,
    max_sessions: u32,
    max_n: u32,
    n_by_sequence: [u32; 5],
    delta_hundredths: u32,
    theta: u32,
    target_bits: u32,
) -> Result<(), ProtocolError> {
    if k != 182
        || max_sessions != 5
        || max_n != 65
        || n_by_sequence != [22, 33, 44, 54, 65]
        || delta_hundredths != 49
        || theta != 2
        || target_bits != 128
    {
        return Err(ProtocolError("formal parameter constants changed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn growth_stops_before_resource_cap() {
        for (index, expected) in N_BY_SEQUENCE.into_iter().enumerate() {
            assert_eq!(n_for_sequence(index as u32 + 1).unwrap(), expected);
            let proof_counter = index as f64 + 2.0;
            let formula = (6.0 * 6.0_f64.ln() * proof_counter).ceil() as u32;
            assert_eq!(expected, formula);
        }
        assert_eq!(
            n_for_sequence(6),
            Err(LifecycleError::ResourceCapExceeded {
                required_n: 76,
                limit: 65
            })
        );
    }

    #[test]
    fn production_parameter_gate_accepts_formal_values_and_rejects_mutations() {
        assert_eq!(production_parameters(), Ok(()));
        assert!(validate_production_parameters(181, 5, 65, N_BY_SEQUENCE, 49, 2, 128).is_err());
        assert!(validate_production_parameters(182, 4, 65, N_BY_SEQUENCE, 49, 2, 128).is_err());
        assert!(validate_production_parameters(182, 5, 64, N_BY_SEQUENCE, 49, 2, 128).is_err());
        assert!(
            validate_production_parameters(182, 5, 65, [22, 33, 44, 54, 64], 49, 2, 128).is_err()
        );
        assert!(validate_production_parameters(182, 5, 65, N_BY_SEQUENCE, 48, 2, 128).is_err());
        assert!(validate_production_parameters(182, 5, 65, N_BY_SEQUENCE, 49, 1, 128).is_err());
        assert!(validate_production_parameters(182, 5, 65, N_BY_SEQUENCE, 49, 2, 127).is_err());
    }

    #[test]
    fn retry_does_not_allocate_and_terminal_states_keep_sequence() {
        let mut keys = KeyLifecycle::bootstrap(1).unwrap();
        let first = keys.reserve_session().unwrap();
        assert_eq!(first.sequence, 1);
        assert_eq!(first.proof_counter, 2);
        assert_eq!(first.n, 22);
        assert_eq!(keys.retry_session(&first).unwrap(), first);
        assert_eq!(keys.group(1).unwrap().allocated_sequences(), 1);
        keys.finish_session(&first).unwrap();
        assert_eq!(keys.group(1).unwrap().allocated_sequences(), 1);
        assert!(keys.finish_session(&first).is_err());
        assert_eq!(keys.reserve_session().unwrap().sequence, 2);
    }

    #[test]
    fn forged_retry_and_finish_records_cannot_change_the_allocation() {
        let mut keys = KeyLifecycle::bootstrap(1).unwrap();
        let reservation = keys.reserve_session().unwrap();

        let mut changed_n = reservation;
        changed_n.n = MAX_N_BY_RESOURCE;
        assert_eq!(
            keys.retry_session(&changed_n),
            Err(LifecycleError::ReservationMismatch)
        );
        assert_eq!(
            keys.finish_session(&changed_n),
            Err(LifecycleError::ReservationMismatch)
        );
        assert_eq!(keys.retry_session(&reservation), Ok(reservation));
        assert_eq!(keys.group(1).unwrap().in_flight(), 1);

        let mut changed_group = reservation;
        changed_group.group_id = 2;
        assert_eq!(
            keys.finish_session(&changed_group),
            Err(LifecycleError::ReservationMismatch)
        );
        keys.finish_session(&reservation).unwrap();
        assert_eq!(keys.group(1).unwrap().in_flight(), 0);
        assert_eq!(keys.group(2).unwrap().in_flight(), 0);
    }

    #[test]
    fn last_allocation_exhausts_group_and_rotation_drains_old_work() {
        let mut keys = KeyLifecycle::bootstrap(1).unwrap();
        let reservations: Vec<_> = (0..MAX_SESSIONS_PER_KEY_GROUP)
            .map(|_| keys.reserve_session().unwrap())
            .collect();
        assert_eq!(reservations[0].n, 22);
        assert_eq!(reservations[4].n, 65);
        assert_eq!(
            keys.reserve_session(),
            Err(LifecycleError::ActiveGroupExhausted)
        );

        assert_eq!(keys.rotate().unwrap(), 1);
        assert_eq!(keys.active_group_id(), Some(2));
        assert_eq!(keys.group(1).unwrap().status(), GroupStatus::Draining);
        assert!(keys.group(1).unwrap().private_key_present());
        assert_eq!(keys.reserve_session(), Err(LifecycleError::NoReadyStandby));
        for _ in 0..u32::from(FINAL_K) {
            keys.advance_key_generation();
        }
        assert_eq!(keys.standby_group_id(), Some(3));
        assert_eq!(keys.reserve_session().unwrap().group_id, 2);
        for reservation in reservations {
            keys.finish_session(&reservation).unwrap();
        }
        assert!(!keys.group(1).unwrap().private_key_present());
        assert!(keys.group(1).unwrap().public_keys_present());
    }

    #[test]
    fn replenishment_progresses_without_business_idle_and_never_exposes_partial_group() {
        let mut keys = KeyLifecycle::bootstrap(1).unwrap();
        keys.rotate().unwrap();
        assert_eq!(keys.standby_group_id(), None);
        assert_eq!(keys.pending_generated_layers(), 0);
        for expected in 1..=u32::from(FINAL_K) {
            assert_eq!(keys.advance_key_generation(), expected);
            if expected < u32::from(FINAL_K) {
                assert_eq!(keys.standby_group_id(), None);
                assert_eq!(keys.reserve_session(), Err(LifecycleError::NoReadyStandby));
            }
        }
        assert_eq!(keys.standby_group_id(), Some(3));
        assert_eq!(keys.group(3).unwrap().status(), GroupStatus::ReadyStandby);
    }

    #[test]
    fn backup_recovery_requires_a_completely_new_group() {
        let mut keys = KeyLifecycle::bootstrap(10).unwrap();
        let old = keys.reserve_session().unwrap();
        keys.after_backup_restore(20).unwrap();
        assert!(keys.reserve_session().is_err());
        assert!(!keys.group(10).unwrap().private_key_present());
        assert!(keys.group(10).unwrap().public_keys_present());
        assert_eq!(keys.group(10).unwrap().in_flight(), 0);
        assert_eq!(keys.group(11).unwrap().in_flight(), 0);
        assert!(keys.finish_session(&old).is_err());
        keys.retire_verification_keys(10).unwrap();
        assert!(!keys.group(10).unwrap().public_keys_present());
        for _ in 0..u32::from(FINAL_K) {
            keys.advance_key_generation();
        }
        assert_eq!(keys.activate_recovery_group().unwrap(), 20);
        assert_eq!(keys.reserve_session(), Err(LifecycleError::NoReadyStandby));
        for _ in 0..u32::from(FINAL_K) {
            keys.advance_key_generation();
        }
        assert_eq!(keys.standby_group_id(), Some(21));
        assert_eq!(keys.reserve_session().unwrap().group_id, 20);
    }
}
