\* SPDX-FileCopyrightText: © 2026 Phala Network <dstack@phala.network>
\* SPDX-License-Identifier: Apache-2.0

---------------------------- MODULE DiskMigration ----------------------------
(***************************************************************************)
(* Data disk setup and LUKS key migration across KMS key epochs, as        *)
(* implemented by dstack-util (system_setup.rs: setup_data_disk,           *)
(* luks_setup, open_encrypted_volume; system_setup/luks.rs:                *)
(* sync_luks_epochs).                                                      *)
(*                                                                         *)
(* A key epoch abstracts the (root, app) epoch pair: the disk key differs  *)
(* per epoch and the KMS serves every epoch up to the current one. A boot  *)
(* fetches its keys once, so it targets the epoch current at its start;    *)
(* the KMS may rotate at any time.                                         *)
(*                                                                         *)
(* The header has two keyslots and a token recording a keyslot and its     *)
(* epoch. A migration changes an in-memory copy of it and stores the copy  *)
(* on the device twice, each time the keyslot areas before the header. The *)
(* two header copies are one step: they are synced one at a time, and a    *)
(* torn or outdated copy is repaired from the other one on the next load.  *)
(* luksFormat, its token import and config --label change the device and   *)
(* are atomic. A crash can stop the boot between any two steps.            *)
(***************************************************************************)
EXTENDS Integers

CONSTANTS MaxEpoch

Slots == {0, 1}
NoKey == -1
NoToken == [slot |-> -1, epoch |-> -1]
Tokens == {NoToken} \cup [slot: Slots, epoch: 0..MaxEpoch]

VARIABLES
    current,  \* current key epoch on chain
    target,   \* epoch whose keys this boot fetched
    luks,     \* the device holds a LUKS header
    slots,    \* keyslots in the header: Slots -> key epoch or NoKey
    token,    \* the dstack-kms token
    area,     \* key material in the keyslot areas: Slots -> key epoch or NoKey
    intact,   \* keyslots whose area is complete and matches the header
    mslots,   \* the in-memory copy of slots
    mtoken,   \* the in-memory copy of token
    dirty,    \* keyslots whose area in the copy differs from the device
    init,     \* the header carries the initializing label
    pc,       \* boot step
    oldSlot,  \* sync_luks_epochs: the recorded keyslot being migrated from
    slot,     \* sync_luks_epochs: the keyslot holding the target key
    hasData   \* applications have written data to the volume

disk == <<luks, slots, token, area, intact, init>>
copy == <<mslots, mtoken, dirty>>
vars == <<current, target, disk, copy, pc, oldSlot, slot, hasData>>

Keyslots(ss) == {s \in Slots: ss[s] # NoKey}
StoredEpoch == IF mtoken = NoToken THEN 0 ELSE mtoken.epoch
\* The keyslots of the copy a key opens.
Opens(key) == {s \in dirty \cup intact: mslots[s] = key}
First(S) == IF 0 \in S THEN 0 ELSE 1

Init ==
    /\ current \in 0..MaxEpoch
    /\ target = 0
    /\ luks = FALSE
    /\ slots = [s \in Slots |-> NoKey] /\ token = NoToken
    /\ area = slots /\ intact = {}
    /\ mslots = slots /\ mtoken = token /\ dirty = {}
    /\ init = FALSE
    /\ pc = "off"
    /\ oldSlot = 0 /\ slot = 0
    /\ hasData = FALSE

Rotate ==
    /\ current < MaxEpoch
    /\ current' = current + 1
    /\ UNCHANGED <<target, disk, copy, pc, oldSlot, slot, hasData>>

\* setup_data_disk: an initialized disk is opened; an interrupted
\* initialization or a blank disk is formatted.
Boot ==
    /\ pc = "off"
    /\ target' = current
    /\ pc' = IF luks /\ ~init THEN "load" ELSE "format"
    /\ UNCHANGED <<current, disk, copy, oldSlot, slot, hasData>>

\* luks_setup: luksFormat with the initializing label, key in keyslot 0.
Format ==
    /\ pc = "format"
    /\ luks' = TRUE /\ init' = TRUE
    /\ slots' = [s \in Slots |-> IF s = 0 THEN target ELSE NoKey]
    /\ token' = NoToken
    /\ area' = slots' /\ intact' = {0}
    /\ pc' = IF target > 0 THEN "formatToken" ELSE "load"
    /\ UNCHANGED <<current, target, copy, oldSlot, slot, hasData>>

FormatToken ==
    /\ pc = "formatToken"
    /\ token' = [slot |-> 0, epoch |-> target]
    /\ pc' = "load"
    /\ UNCHANGED <<current, target, luks, slots, area, intact, init, copy, oldSlot, slot, hasData>>

\* load_luks_header.
Load ==
    /\ pc = "load"
    /\ mslots' = slots /\ mtoken' = token /\ dirty' = {}
    /\ pc' = "sync"
    /\ UNCHANGED <<current, target, disk, oldSlot, slot, hasData>>

\* sync_luks_epochs, entry.
Sync ==
    /\ pc = "sync"
    /\ LET old == IF mtoken = NoToken THEN 0 ELSE mtoken.slot IN
       CASE StoredEpoch > target -> pc' = "fail" /\ UNCHANGED <<oldSlot, slot>>
         [] Opens(target) # {} -> pc' = "record" /\ slot' = First(Opens(target)) /\ UNCHANGED oldSlot
         [] StoredEpoch = target -> pc' = "fail" /\ UNCHANGED <<oldSlot, slot>>
         \* The recorded keyslot must exist and open with the recorded epoch.
         [] old \notin Opens(StoredEpoch) -> pc' = "fail" /\ UNCHANGED <<oldSlot, slot>>
         [] OTHER -> pc' = "addKey" /\ oldSlot' = old /\ UNCHANGED slot
    /\ UNCHANGED <<current, target, disk, copy, hasData>>

\* Add the target key in the other keyslot, dropping a stale one there.
AddKey ==
    /\ pc = "addKey"
    /\ mslots' = [mslots EXCEPT ![1 - oldSlot] = target]
    /\ dirty' = {1 - oldSlot}
    /\ slot' = 1 - oldSlot
    /\ pc' = "record"
    /\ UNCHANGED <<current, target, disk, mtoken, oldSlot, hasData>>

\* record_luks_epochs: record the target epoch for the keyslot that holds it.
\* A disk at epoch 0 without a token keeps none and uses keyslot 0.
Record ==
    /\ pc = "record"
    /\ LET legacy == target = 0 /\ mtoken = NoToken
           recorded == [slot |-> slot, epoch |-> target] IN
       CASE legacy /\ slot # 0 -> pc' = "fail" /\ UNCHANGED mtoken
         [] legacy \/ mtoken = recorded -> pc' = "killOld" /\ UNCHANGED mtoken
         [] OTHER -> pc' = "storeKey" /\ mtoken' = recorded
    /\ UNCHANGED <<current, target, disk, mslots, dirty, oldSlot, slot, hasData>>

KillOld ==
    /\ pc = "killOld"
    /\ mslots' = [s \in Slots |-> IF s = slot THEN mslots[s] ELSE NoKey]
    /\ dirty' = Keyslots(mslots) \ {slot}
    /\ pc' = IF dirty' = {} THEN "open" ELSE "storeKill"
    /\ UNCHANGED <<current, target, disk, mtoken, oldSlot, slot, hasData>>

\* store_luks_header, after recording the target key and after removing the old
\* one. A changed area is first unusable but may still hold the old key.
StoreStart ==
    /\ pc \in {"storeKey", "storeKill"}
    /\ intact' = intact \ dirty
    /\ pc' = IF pc = "storeKey" THEN "storeKeyArea" ELSE "storeKillArea"
    /\ UNCHANGED <<current, target, luks, slots, token, area, init, copy, oldSlot, slot, hasData>>

StoreAreas ==
    /\ pc \in {"storeKeyArea", "storeKillArea"}
    /\ area' = [s \in Slots |-> IF s \in dirty THEN mslots[s] ELSE area[s]]
    /\ pc' = IF pc = "storeKeyArea" THEN "storeKeyHeader" ELSE "storeKillHeader"
    /\ UNCHANGED <<current, target, luks, slots, token, intact, init, copy, oldSlot, slot, hasData>>

StoreHeader ==
    /\ pc \in {"storeKeyHeader", "storeKillHeader"}
    /\ slots' = mslots /\ token' = mtoken
    /\ intact' = (intact \cup dirty) \cap Keyslots(mslots)
    /\ dirty' = {}
    /\ pc' = IF pc = "storeKeyHeader" THEN "killOld" ELSE "open"
    /\ UNCHANGED <<current, target, luks, area, init, mslots, mtoken, oldSlot, slot, hasData>>

\* luksOpen with the target key, from the in-memory copy.
Open ==
    /\ pc = "open"
    /\ pc' = CASE slot \notin Opens(target) -> "fail"
               [] init -> "mkfs"
               [] OTHER -> "running"
    /\ UNCHANGED <<current, target, disk, copy, oldSlot, slot, hasData>>

\* mkfs on the volume, then cryptsetup config --label= on the device.
Mkfs ==
    /\ pc = "mkfs"
    /\ init' = FALSE
    /\ pc' = "running"
    /\ UNCHANGED <<current, target, luks, slots, token, area, intact, copy, oldSlot, slot, hasData>>

WriteData ==
    /\ pc = "running" /\ ~hasData
    /\ hasData' = TRUE
    /\ UNCHANGED <<current, target, disk, copy, pc, oldSlot, slot>>

\* Shutdown, a crash at any step, or a restart after a failed boot.
Stop ==
    /\ pc # "off"
    /\ pc' = "off"
    /\ UNCHANGED <<current, target, disk, copy, oldSlot, slot, hasData>>

Next ==
    \/ Rotate \/ Boot \/ Format \/ FormatToken \/ Load \/ Sync \/ AddKey
    \/ Record \/ KillOld \/ StoreStart \/ StoreAreas \/ StoreHeader
    \/ Open \/ Mkfs \/ WriteData \/ Stop

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
TypeOK ==
    /\ current \in 0..MaxEpoch /\ target \in 0..current
    /\ slots \in [Slots -> {NoKey} \cup (0..MaxEpoch)]
    /\ token \in Tokens

\* A boot never fails: a failed boot fails again on every retry.
NoBootFailure == pc # "fail"

\* Data, once written, stays under a key the KMS still serves.
DataRecoverable == hasData => (luks /\ \E s \in intact: slots[s] <= current)

\* The recorded keyslot opens with the recorded epoch's key at every step.
RecordedKeyslotUsable ==
    luks /\ ~init =>
        LET recorded == IF token = NoToken THEN [slot |-> 0, epoch |-> 0] ELSE token IN
        recorded.slot \in intact /\ slots[recorded.slot] = recorded.epoch

\* Reinitialization never runs over data.
NoFormatOverData == pc = "format" => ~hasData

\* A running disk is keyed by its boot's epoch alone, records it, and holds no
\* other key material.
RunningIsMigrated ==
    pc = "running" =>
        /\ Keyslots(slots) = {slot} /\ slots[slot] = target /\ area = slots
        /\ IF token = NoToken THEN target = 0 ELSE token = [slot |-> slot, epoch |-> target]
=============================================================================
