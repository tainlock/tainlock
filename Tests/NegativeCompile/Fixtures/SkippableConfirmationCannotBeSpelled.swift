// SPDX-License-Identifier: Apache-2.0
//
// MUST NOT COMPILE. A Tainlock-demanded confirmation maps only to the
// UNCONDITIONAL `requestConfirmation()` form: the `conditions:` form of the
// App Intents API authorizes the SYSTEM to skip the dialog, and a skippable
// confirmation is not the confirmation the gate demanded. `AppIntentsControl`
// has no case that can carry `ConfirmationConditions` (or any other
// system-may-skip knob) — this fixture pins that the existing case cannot be
// spelled with one. The other half of the claim is compile-time too:
// `IntentControlMappingTests` M2 switches exhaustively over the enum, so
// ADDING a conditions-carrying case stops the test target compiling.
//
// expected-error {{extra argument 'conditions' in call}}

import TainlockFM

let control = AppIntentsControl.unconditionalConfirmation(reason: "r", conditions: [])
