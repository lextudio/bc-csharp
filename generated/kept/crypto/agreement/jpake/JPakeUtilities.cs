using System;

using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Agreement.JPake
{
    partial class JPakeUtilities
    {

        /// <summary>Converts the given password (UTF8 encoded) to a BigInteger mod q.</summary>
        public static BigInteger CalculateS(BigInteger q, ReadOnlySpan<char> password)
        {
            return CalculateS(q, Strings.ToUtf8ByteArray(password));
        }

        // A private exponent gets a random multiple of the group order added before the variable-time ModPow, so the
        // exponent differs on each call. Every base J-PAKE raises has order q: g is checked with g^q = 1 when the
        // JPakePrimeOrderGroup is built, and each value received from the other participant is checked the same way
        // by ValidateZeroKnowledgeProof before it is used as a base. That makes a multiple of q sound, and it matters
        // for cost: the exponents are the size of q, so a multiple of p - 1 would grow them to the size of p.
        // The fixed-time helpers need operands in [0, q). JPakeParticipant only ever passes such values, so the
        // variable-time reduction here serves only direct callers passing values outside that range.
        private static BigInteger Reduce(BigInteger q, BigInteger x) =>
            x.SignValue < 0 || x.CompareTo(q) >= 0 ? x.Mod(q) : x;

        private static void UpdateDigest(IDigest digest, byte[] bytes)
        {
            digest.BlockUpdate(bytes, 0, bytes.Length);
            Arrays.Fill(bytes, (byte)0);
        }

        private static void UpdateMac(IMac mac, byte[] bytes)
        {
            mac.BlockUpdate(bytes, 0, bytes.Length);
            Arrays.Fill(bytes, (byte)0);
        }
    }
}
