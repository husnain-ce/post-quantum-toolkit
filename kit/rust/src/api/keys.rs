// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::fmt;

use zeroize::Zeroizing;

use super::{Id, suite_named};
use crate::envelope::Secret;
use crate::keys::{self, Public, Seed};
use crate::rules::Result;
use crate::suites::Use;

/// Writes the two types for one use of a key.
macro_rules! key_pair {
    (
        $use:expr,
        $(#[$public_doc:meta])* $public:ident,
        $(#[$secret_doc:meta])* $secret:ident,
    ) => {
        $(#[$public_doc])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $public(pub(super) Public);

        impl $public {
            /// Reads the text of a key, or a file with comments and one key.
            ///
            /// # Errors
            /// [`BadKey`](crate::ErrorKind::BadKey) if the text is no valid key
            /// of this type.
            pub fn parse(text: impl AsRef<[u8]>) -> Result<Self> {
                Public::parse(text.as_ref(), $use).map(Self)
            }

            /// The identifier that files carry. Compare it over a channel that
            /// you trust.
            #[must_use]
            pub fn id(&self) -> Id {
                Id(self.0.id)
            }

            /// The name of the suite.
            #[must_use]
            pub fn suite(&self) -> &'static str {
                self.0.suite.name()
            }
        }

        /// The text that `parse` reads.
        impl fmt::Display for $public {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0.text())
            }
        }

        impl fmt::Debug for $public {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({}, {})", stringify!($public), self.suite(), self.id())
            }
        }

        $(#[$secret_doc])*
        ///
        /// The secret is overwritten in memory when the key is dropped, as far
        /// as the libraries below allow. `Display` and `Debug` hide it.
        pub struct $secret {
            public: $public,
            seed: Seed,
        }

        impl $secret {
            /// Makes a key for the suite with this name.
            ///
            /// # Errors
            /// [`BadArgument`](crate::ErrorKind::BadArgument) if there is no
            /// such suite. [`Failed`](crate::ErrorKind::Failed) if the system
            /// gives no random bytes.
            pub fn generate(suite: &str) -> Result<Self> {
                keys::generate(suite_named(suite)?, $use).map(Self::from_parts)
            }

            /// Reads the text of a key, or a file with comments and one key.
            ///
            /// # Errors
            /// [`BadKey`](crate::ErrorKind::BadKey) if the text is no valid key
            /// of this type. The error does not repeat any part of the text.
            pub fn parse(text: impl AsRef<[u8]>) -> Result<Self> {
                keys::parse_secret(text.as_ref(), $use).map(Self::from_parts)
            }

            fn from_parts((public, seed): (Public, Seed)) -> Self {
                Self { public: $public(public), seed }
            }

            /// The half to give away.
            #[must_use]
            pub fn public(&self) -> &$public {
                &self.public
            }

            /// The secret itself, as the text that `parse` reads. Whoever has
            /// it has the key.
            #[must_use]
            pub fn secret_text(&self) -> Zeroizing<String> {
                keys::secret_text(self.public.0.suite, $use, &self.seed)
            }

            pub(super) fn secret(&self) -> Secret<'_> {
                Secret { public: &self.public.0, seed: &self.seed }
            }
        }

        /// Names the kind and the suite, and hides the secret.
        impl fmt::Display for $secret {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&keys::hidden_text(self.public.0.suite, $use))
            }
        }

        impl fmt::Debug for $secret {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }
    };
}

key_pair!(
    Use::Encryption,
    /// Encrypts files for one recipient. It is public.
    EncryptionKey,
    /// Opens the files that were made for its public half.
    DecryptionKey,
);

key_pair!(
    Use::Signing,
    /// Checks the signatures of one signer. It is public.
    VerificationKey,
    /// Signs files.
    SigningKey,
);
