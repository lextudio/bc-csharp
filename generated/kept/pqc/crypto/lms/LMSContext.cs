using System;

using Org.BouncyCastle.Crypto;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class LmsContext
    {

        /// <summary>Return the q.</summary>
        // TODO[api] Remove
        [Obsolete("Use 'OutputQ' instead")]
        public byte[] Q {
        	get {
	            // Length is the maximum N over the LM-OTS parameter sets, plus the two checksum bytes that the
	            // caller appends; OutputQ writes only the N bytes of Q and lets the caller size the buffer.
	            const int MAX_HASH = 32;
	            byte[] Q = new byte[MAX_HASH + 2];
	            OutputQ(Q, 0);
	            return Q;
	        }
        }

        /// <summary>Write Q, the message hash, to the given span. The context cannot be used afterwards.
        /// </summary>
        /// <remarks>A caller that goes on to append the LM-OTS checksum needs two bytes beyond the value
        /// written here.</remarks>
        /// <param name="output">The span Q is to be copied into.</param>
        /// <returns>The number of bytes written.</returns>
        public int OutputQ(Span<byte> output)
        {
            IDigest digest = Digest;
            int qLen = digest.GetDigestSize();
            Check.OutputLength(output, qLen, "output buffer too short");

            digest.DoFinal(output);
            this.digest = null;
            return qLen;
        }

        // The digest is finalized by OutputQ and released, so every later use is a caller error.
        private IDigest Digest => digest ?? throw new InvalidOperationException("context already used");

        internal LmsSignedPubKey[] SignedPubKeys => signedPubKeys;

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            Digest.BlockUpdate(input);
        }

        /// <summary>Not supported: the context must be finalized by <c>OutputQ</c>.</summary>
        /// <param name="output">Unused.</param>
        /// <returns>Does not return.</returns>
        /// <exception cref="NotSupportedException">Always.</exception>
        public int DoFinal(Span<byte> output) => throw NoDirectFinalization();

        private static NotSupportedException NoDirectFinalization() =>
            new NotSupportedException("LmsContext must be finalized by OutputQ");
    }
}
