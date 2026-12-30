using System;
using System.Diagnostics;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class LMOts
    {

        /// <summary>Generate the public key for a private key (RFC 8554 Algorithm 1).</summary>
        /// <param name="privateKey">The private key.</param>
        /// <returns>The public key.</returns>
        // TODO[api] Remove. Nothing calls this: the key derives its own public key.
        public static LMOtsPublicKey LmsOtsGeneratePublicKey(LMOtsPrivateKey privateKey) =>
            privateKey.GeneratePublicKey();

        // TODO[api] Rename
        // TODO[api] Remove on promotion
        //
        // Not marked obsolete, although the name alone earns it: this is the only public route from a message to
        // an LM-OTS signature, since the Q it computes in between comes from the internal LmsContext.CollectQ.
        // Deprecating it would need that step made public first, which is only worth doing if standalone LM-OTS
        // signing has users - RFC 8554 does not offer it as a signature scheme in its own right - so it waits for
        // the promotion that makes this whole class internal.
        /// <summary>Generate a signature for a message.</summary>
        /// <param name="sigParams">The LMS signature parameters.</param>
        /// <param name="privateKey">The private key.</param>
        /// <param name="path">The authentication path.</param>
        /// <param name="message">The message.</param>
        /// <param name="preHashed">true if the message has already been hashed.</param>
        /// <returns>The signature.</returns>
        public static LMOtsSignature lm_ots_generate_signature(LMSigParameters sigParams, LMOtsPrivateKey privateKey,
            byte[][] path, byte[] message, bool preHashed)
        {
            // The randomizer C is an input to Q and is carried in the signature for the verifier to reuse, so a
            // caller supplying Q must supply the C it hashed into it; there is no parameter here to receive it.
            if (preHashed)
                throw new ArgumentException("pre-hashed signing must use LMOtsGenerateSignature", nameof(preHashed));

            //
            // Add the randomizer.
            //
            LmsContext qCtx = privateKey.GetSignatureContext(sigParams, path);

            LmsUtilities.ByteArray(message, 0, message.Length, qCtx);

            byte[] Q = qCtx.CollectQ(privateKey.Parameters);

            return LMOtsGenerateSignature(privateKey, Q, qCtx.C);
        }

        /// <summary>Calculate the public key value implied by the signature of a context.</summary>
        /// <param name="context">The context.</param>
        /// <returns>The calculated public key value.</returns>
        // TODO[api] Remove on promotion
        public static byte[] LMOtsValidateSignatureCalculate(LmsContext context) => context.CalculateKc();
    }
}
