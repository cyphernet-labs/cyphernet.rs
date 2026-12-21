// Set of libraries for privacy-preserving networking apps
//
// SPDX-License-Identifier: Apache-2.0
//
// Designed and written in 2023-2026 by Dr. Maxim Orlovsky <orlovsky@cyphernet.io>
//
// Copyright 2022-2026 Cyphernet Labs, Institute for Distributed and Cognitive Computing.
// All rights reserved.
//
// Copyright (C) 2021-2025 Dr Maxim Orlovsky.
// All rights under the above copyrights are reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
// in compliance with the License. You may obtain a copy of the License at
//
//        http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software distributed under the License
// is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
// or implied. See the License for the specific language governing permissions and limitations under
// the License.

use cypher::Ecdh;

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Display)]
pub enum InitiatorPattern {
    #[display("N")]
    No,

    #[display("X")]
    Xmitted,

    #[display("K")]
    Known,

    #[display("I")]
    Immediately,
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Display)]
pub enum OneWayPattern {
    #[display("N")]
    No,

    #[display("X")]
    Xmitted,

    #[display("K")]
    Known,
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Display)]
pub enum PreMsgKeyPat {
    #[display("-> s")]
    InitiatorStatic,

    #[display("<- s")]
    ResponderStatic,

    #[display("")]
    Empty,
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Display)]
#[display("{initiator}{responder}")]
pub struct HandshakePattern {
    pub initiator: InitiatorPattern,
    pub responder: OneWayPattern,
}

impl HandshakePattern {
    pub fn nn() -> Self {
        Self {
            initiator: InitiatorPattern::No,
            responder: OneWayPattern::No,
        }
    }

    pub fn pre_messages(self) -> &'static [PreMsgKeyPat] {
        match (self.initiator, self.responder) {
            (InitiatorPattern::No, OneWayPattern::No) => &[PreMsgKeyPat::Empty],
            (InitiatorPattern::No, OneWayPattern::Known) => &[PreMsgKeyPat::ResponderStatic],
            (InitiatorPattern::No, OneWayPattern::Xmitted) => &[PreMsgKeyPat::Empty],
            (InitiatorPattern::Xmitted, OneWayPattern::No) => &[PreMsgKeyPat::Empty],
            (InitiatorPattern::Xmitted, OneWayPattern::Known) => &[PreMsgKeyPat::ResponderStatic],
            (InitiatorPattern::Xmitted, OneWayPattern::Xmitted) => &[PreMsgKeyPat::Empty],
            (InitiatorPattern::Known, OneWayPattern::No) => &[PreMsgKeyPat::InitiatorStatic],
            (InitiatorPattern::Known, OneWayPattern::Known) => {
                &[PreMsgKeyPat::InitiatorStatic, PreMsgKeyPat::ResponderStatic]
            }
            (InitiatorPattern::Known, OneWayPattern::Xmitted) => &[PreMsgKeyPat::InitiatorStatic],
            (InitiatorPattern::Immediately, OneWayPattern::No) => &[PreMsgKeyPat::Empty],
            (InitiatorPattern::Immediately, OneWayPattern::Known) => {
                &[PreMsgKeyPat::ResponderStatic]
            }
            (InitiatorPattern::Immediately, OneWayPattern::Xmitted) => &[PreMsgKeyPat::Empty],
        }
    }

    pub fn message_patterns(self, is_initiator: bool) -> &'static [&'static [MessagePattern]] {
        if is_initiator {
            match (self.initiator, self.responder) {
                (InitiatorPattern::No, OneWayPattern::No) => &[&[MessagePattern::E]],
                (InitiatorPattern::No, OneWayPattern::Known) => {
                    &[&[MessagePattern::E, MessagePattern::ES]]
                }
                (InitiatorPattern::No, OneWayPattern::Xmitted) => &[&[MessagePattern::E]],
                (InitiatorPattern::Xmitted, OneWayPattern::No) => {
                    &[&[MessagePattern::E], &[MessagePattern::S, MessagePattern::SE]]
                }
                (InitiatorPattern::Xmitted, OneWayPattern::Known) => &[
                    &[MessagePattern::E, MessagePattern::ES],
                    &[MessagePattern::S, MessagePattern::SE],
                ],
                (InitiatorPattern::Xmitted, OneWayPattern::Xmitted) => {
                    &[&[MessagePattern::E], &[MessagePattern::S, MessagePattern::SE]]
                }
                (InitiatorPattern::Known, OneWayPattern::No) => &[&[MessagePattern::E]],
                (InitiatorPattern::Known, OneWayPattern::Known) => {
                    &[&[MessagePattern::E, MessagePattern::ES, MessagePattern::SS]]
                }
                (InitiatorPattern::Known, OneWayPattern::Xmitted) => &[&[MessagePattern::E]],
                (InitiatorPattern::Immediately, OneWayPattern::No) => {
                    &[&[MessagePattern::E, MessagePattern::S]]
                }
                (InitiatorPattern::Immediately, OneWayPattern::Known) => &[&[
                    MessagePattern::E,
                    MessagePattern::ES,
                    MessagePattern::S,
                    MessagePattern::SS,
                ]],
                (InitiatorPattern::Immediately, OneWayPattern::Xmitted) => {
                    &[&[MessagePattern::E, MessagePattern::S]]
                }
            }
        } else {
            match (self.initiator, self.responder) {
                (InitiatorPattern::No, OneWayPattern::No) => {
                    &[&[MessagePattern::E, MessagePattern::EE]]
                }
                (InitiatorPattern::No, OneWayPattern::Known) => {
                    &[&[MessagePattern::E, MessagePattern::EE]]
                }
                (InitiatorPattern::No, OneWayPattern::Xmitted) => &[&[
                    MessagePattern::E,
                    MessagePattern::EE,
                    MessagePattern::S,
                    MessagePattern::ES,
                ]],
                (InitiatorPattern::Xmitted, OneWayPattern::No) => {
                    &[&[MessagePattern::E, MessagePattern::EE]]
                }
                (InitiatorPattern::Xmitted, OneWayPattern::Known) => {
                    &[&[MessagePattern::E, MessagePattern::EE]]
                }
                (InitiatorPattern::Xmitted, OneWayPattern::Xmitted) => &[&[
                    MessagePattern::E,
                    MessagePattern::EE,
                    MessagePattern::S,
                    MessagePattern::ES,
                ]],
                (InitiatorPattern::Known, OneWayPattern::No) => {
                    &[&[MessagePattern::E, MessagePattern::EE, MessagePattern::SE]]
                }
                (InitiatorPattern::Known, OneWayPattern::Known) => {
                    &[&[MessagePattern::E, MessagePattern::EE, MessagePattern::SE]]
                }
                (InitiatorPattern::Known, OneWayPattern::Xmitted) => &[&[
                    MessagePattern::E,
                    MessagePattern::EE,
                    MessagePattern::SE,
                    MessagePattern::S,
                    MessagePattern::ES,
                ]],
                (InitiatorPattern::Immediately, OneWayPattern::No) => {
                    &[&[MessagePattern::E, MessagePattern::EE, MessagePattern::SE]]
                }
                (InitiatorPattern::Immediately, OneWayPattern::Known) => {
                    &[&[MessagePattern::E, MessagePattern::EE, MessagePattern::SE]]
                }
                (InitiatorPattern::Immediately, OneWayPattern::Xmitted) => &[&[
                    MessagePattern::E,
                    MessagePattern::EE,
                    MessagePattern::SE,
                    MessagePattern::S,
                    MessagePattern::ES,
                ]],
            }
        }
    }
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct Keyset<E: Ecdh> {
    pub e: Option<E>,
    pub s: Option<E>,
    pub re: Option<E::Pk>,
    pub rs: Option<E::Pk>,
}

impl<E: Ecdh> Keyset<E> {
    pub fn noise_nn() -> Self {
        Self {
            e: None,
            s: None,
            re: None,
            rs: None,
        }
    }

    pub fn pre_message_key(&self, pmkp: PreMsgKeyPat, is_initiator: bool) -> Option<E::Pk> {
        Some(match (pmkp, is_initiator) {
            (PreMsgKeyPat::InitiatorStatic, true) | (PreMsgKeyPat::ResponderStatic, false) => {
                self.expect_s().to_pk().expect("invalid static key")
            }
            (PreMsgKeyPat::ResponderStatic, true) | (PreMsgKeyPat::InitiatorStatic, false) => {
                self.expect_rs().clone()
            }
            (PreMsgKeyPat::Empty, _) => return None,
        })
    }

    pub fn expect_s(&self) -> &E { self.s.as_ref().expect("static key must be known") }

    pub fn expect_e(&self) -> &E {
        self.e.as_ref().expect("local ephemeral key must be known at this stage")
    }

    pub fn expect_re(&self) -> &E::Pk {
        self.re.as_ref().expect("remote ephemeral key must be known at this stage")
    }

    pub fn expect_rs(&self) -> &E::Pk {
        self.rs.as_ref().expect("remote static key must be known at this stage")
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Display)]
#[non_exhaustive] // Future specifications might introduce other tokens.
pub enum MessagePattern {
    #[display("e")]
    E,

    #[display("s")]
    S,

    #[display("ee")]
    EE,

    #[display("es")]
    ES,

    #[display("se")]
    SE,

    #[display("ss")]
    SS,
    // TODO: Support PSK pattern
}

#[cfg(test)]
mod test {
    use super::*;

    const ALL_PATTERNS: [(&str, InitiatorPattern, OneWayPattern); 12] = [
        ("NN", InitiatorPattern::No, OneWayPattern::No),
        ("NK", InitiatorPattern::No, OneWayPattern::Known),
        ("NX", InitiatorPattern::No, OneWayPattern::Xmitted),
        ("XN", InitiatorPattern::Xmitted, OneWayPattern::No),
        ("XK", InitiatorPattern::Xmitted, OneWayPattern::Known),
        ("XX", InitiatorPattern::Xmitted, OneWayPattern::Xmitted),
        ("KN", InitiatorPattern::Known, OneWayPattern::No),
        ("KK", InitiatorPattern::Known, OneWayPattern::Known),
        ("KX", InitiatorPattern::Known, OneWayPattern::Xmitted),
        ("IN", InitiatorPattern::Immediately, OneWayPattern::No),
        ("IK", InitiatorPattern::Immediately, OneWayPattern::Known),
        ("IX", InitiatorPattern::Immediately, OneWayPattern::Xmitted),
    ];

    #[test]
    fn display_formatting_matches_noise_spec() {
        assert_eq!(InitiatorPattern::No.to_string(), "N");
        assert_eq!(InitiatorPattern::Xmitted.to_string(), "X");
        assert_eq!(InitiatorPattern::Known.to_string(), "K");
        assert_eq!(InitiatorPattern::Immediately.to_string(), "I");

        assert_eq!(OneWayPattern::No.to_string(), "N");
        assert_eq!(OneWayPattern::Xmitted.to_string(), "X");
        assert_eq!(OneWayPattern::Known.to_string(), "K");

        assert_eq!(PreMsgKeyPat::InitiatorStatic.to_string(), "-> s");
        assert_eq!(PreMsgKeyPat::ResponderStatic.to_string(), "<- s");
        assert_eq!(PreMsgKeyPat::Empty.to_string(), "");

        assert_eq!(MessagePattern::E.to_string(), "e");
        assert_eq!(MessagePattern::S.to_string(), "s");
        assert_eq!(MessagePattern::EE.to_string(), "ee");
        assert_eq!(MessagePattern::ES.to_string(), "es");
        assert_eq!(MessagePattern::SE.to_string(), "se");
        assert_eq!(MessagePattern::SS.to_string(), "ss");

        assert_eq!(HandshakePattern::nn().to_string(), "NN");
        for (expected, initiator, responder) in ALL_PATTERNS {
            let pat = HandshakePattern {
                initiator,
                responder,
            };
            assert_eq!(pat.to_string(), expected);
        }
    }

    #[test]
    fn all_twelve_fundamental_patterns_match_noise_section_7_5() {
        use MessagePattern::{E, EE, ES, S, SE, SS};
        use PreMsgKeyPat::{Empty, InitiatorStatic, ResponderStatic};

        #[allow(clippy::type_complexity)]
        let spec_table: [(
            &str,
            &[PreMsgKeyPat],
            &[&[MessagePattern]],
            &[&[MessagePattern]],
        ); 12] = [
            ("NN", &[Empty], &[&[E]], &[&[E, EE]]),
            ("NK", &[ResponderStatic], &[&[E, ES]], &[&[E, EE]]),
            ("NX", &[Empty], &[&[E]], &[&[E, EE, S, ES]]),
            ("XN", &[Empty], &[&[E], &[S, SE]], &[&[E, EE]]),
            ("XK", &[ResponderStatic], &[&[E, ES], &[S, SE]], &[&[E, EE]]),
            ("XX", &[Empty], &[&[E], &[S, SE]], &[&[E, EE, S, ES]]),
            ("KN", &[InitiatorStatic], &[&[E]], &[&[E, EE, SE]]),
            ("KK", &[InitiatorStatic, ResponderStatic], &[&[E, ES, SS]], &[&[E, EE, SE]]),
            ("KX", &[InitiatorStatic], &[&[E]], &[&[E, EE, SE, S, ES]]),
            ("IN", &[Empty], &[&[E, S]], &[&[E, EE, SE]]),
            ("IK", &[ResponderStatic], &[&[E, ES, S, SS]], &[&[E, EE, SE]]),
            ("IX", &[Empty], &[&[E, S]], &[&[E, EE, SE, S, ES]]),
        ];

        for ((name, initiator, responder), (spec_name, pre, init_msgs, resp_msgs)) in
            ALL_PATTERNS.into_iter().zip(spec_table)
        {
            assert_eq!(name, spec_name);
            let pat = HandshakePattern {
                initiator,
                responder,
            };
            assert_eq!(pat.pre_messages(), pre, "{name} pre-messages");
            assert_eq!(pat.message_patterns(true), init_msgs, "{name} initiator patterns");
            assert_eq!(pat.message_patterns(false), resp_msgs, "{name} responder patterns");
        }
    }

    #[test]
    fn pattern_validity_and_role_symmetry_invariants() {
        for (name, initiator, responder) in ALL_PATTERNS {
            let pat = HandshakePattern {
                initiator,
                responder,
            };
            let init_w = pat.message_patterns(true);
            let resp_w = pat.message_patterns(false);

            // Role symmetry: initiator writes 1 or 2 acts, responder writes 1 act.
            let expected_init_acts = usize::from(initiator == InitiatorPattern::Xmitted) + 1;
            assert_eq!(init_w.len(), expected_init_acts, "{name}");
            assert_eq!(resp_w.len(), 1, "{name}");

            // Track key availability through pre-messages and alternating acts (Noise §7.3).
            let mut init_e = false;
            let mut resp_e = false;
            let mut init_s_known = pat.pre_messages().contains(&PreMsgKeyPat::InitiatorStatic);
            let mut resp_s_known = pat.pre_messages().contains(&PreMsgKeyPat::ResponderStatic);
            let mut init_s_sent = false;
            let mut resp_s_sent = false;

            assert_eq!(init_s_known, initiator == InitiatorPattern::Known, "{name}");
            assert_eq!(resp_s_known, responder == OneWayPattern::Known, "{name}");

            let mut acts = Vec::new();
            acts.push((true, init_w[0]));
            acts.push((false, resp_w[0]));
            if init_w.len() == 2 {
                acts.push((true, init_w[1]));
            }

            for (from_initiator, seq) in acts {
                for token in seq {
                    match (from_initiator, token) {
                        (true, MessagePattern::E) => {
                            assert!(!init_e, "{name}: duplicate initiator e");
                            init_e = true;
                        }
                        (false, MessagePattern::E) => {
                            assert!(!resp_e, "{name}: duplicate responder e");
                            resp_e = true;
                        }
                        (true, MessagePattern::S) => {
                            assert!(!init_s_known && !init_s_sent, "{name}: redundant initiator s");
                            init_s_known = true;
                            init_s_sent = true;
                        }
                        (false, MessagePattern::S) => {
                            assert!(!resp_s_known && !resp_s_sent, "{name}: redundant responder s");
                            resp_s_known = true;
                            resp_s_sent = true;
                        }
                        (_, MessagePattern::EE) => assert!(init_e && resp_e, "{name}: ee"),
                        (_, MessagePattern::ES) => assert!(init_e && resp_s_known, "{name}: es"),
                        (_, MessagePattern::SE) => assert!(init_s_known && resp_e, "{name}: se"),
                        (_, MessagePattern::SS) => {
                            assert!(init_s_known && resp_s_known, "{name}: ss");
                        }
                    }
                }
            }

            assert!(init_e && resp_e, "{name}: both parties must send ephemeral keys");
            assert_eq!(
                init_s_sent,
                matches!(initiator, InitiatorPattern::Xmitted | InitiatorPattern::Immediately),
                "{name}"
            );
            assert_eq!(resp_s_sent, responder == OneWayPattern::Xmitted, "{name}");
        }
    }
}
