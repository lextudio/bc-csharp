using System;
using System.Diagnostics;
using System.IO;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.IO;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpEncryptedData
    {
        partial class TruncatedStream
        {
            private const int LookAheadSize = 22;
            private const int LookAheadBufSize = 512;
            private const int LookAheadBufLimit = LookAheadBufSize - LookAheadSize;
        }

        internal IBufferedCipher CreateBufferedCipher(string cipherName)
        {
            string mode = IsIntegrityProtected() ? "CFB" : "OpenPGPCFB";
            string algorithm = $"{cipherName}/{mode}/NoPadding";
            return CipherUtilities.GetCipher(algorithm);
        }

        internal static void QuickCheck(byte[] prefix)
        {
            int pLen = prefix.Length;
            Debug.Assert(pLen >= 4);

            byte p1 = prefix[pLen - 4];
            byte p2 = prefix[pLen - 3];
            byte v1 = prefix[pLen - 2];
            byte v2 = prefix[pLen - 1];

            bool repeatCheckPassed = v1 == p1 && v2 == p2;

            /*
             * NB: Some PGP versions produce 0 for the extra bytes rather than repeating the two previous bytes.
             */
            bool zerosCheckPassed = v1 == 0 && v2 == 0;

            if (!repeatCheckPassed && !zerosCheckPassed)
                throw new PgpDataValidationException("quick check failed.");
        }
    }
}
