using System;
using System.IO;

using Org.BouncyCastle.Crypto;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class LmsEngine
    {

        /// <summary>
        /// Sign a message in one step with the current one-time key of <paramref name="privateKey"/>.
        /// </summary>
        /// <remarks>
        /// For tests. The library signs through <see cref="LmsPrivateKeyParameters.GenerateLmsContext"/> so that
        /// the message can be absorbed as it arrives, and bc-java dropped the one-step form at promotion.
        /// </remarks>
        internal static LmsSignature GenerateSign(LmsPrivateKeyParameters privateKey, byte[] message)
        {
            LmsContext context = privateKey.GenerateLmsContext();

            context.BlockUpdate(message, 0, message.Length);

            return GenerateSign(context);
        }

        /// <summary>
        /// Sign a message in one step with the current one-time key of <paramref name="privateKey"/>, which the
        /// signature advances past.
        /// </summary>
        /// <remarks>
        /// For tests, as <see cref="GenerateSign(LmsPrivateKeyParameters, byte[])"/> is.
        /// </remarks>
        internal static HssSignature GenerateHssSignature(HssPrivateKeyParameters privateKey, byte[] message)
        {
            // The key claims its own index and the bottom key's one-time index under the one monitor; claiming
            // here as well would reopen the window between the two.
            LmsContext context = privateKey.GenerateLmsContext();

            context.BlockUpdate(message, 0, message.Length);

            return CreateHssSignature(privateKey.Level, context);
        }

        private static HssSignature CreateHssSignature(int level, LmsContext context) =>
            new HssSignature(level - 1, context.SignedPubKeys, GenerateSign(context));

        /// <summary>
        /// Verify a signature over a message in one step, the counterpart of
        /// <see cref="GenerateHssSignature(HssPrivateKeyParameters, byte[])"/> and here for the same reason.
        /// </summary>
        internal static bool VerifyHssSignature(HssPublicKeyParameters publicKey, HssSignature signature,
            byte[] message)
        {
            LmsContext context = publicKey.GenerateLmsContext(signature);

            context.BlockUpdate(message, 0, message.Length);

            return VerifyHssSignature(publicKey, context);
        }
    }
}
