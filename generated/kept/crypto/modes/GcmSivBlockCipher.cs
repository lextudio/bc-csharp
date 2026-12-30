using System;
using System.IO;

using Org.BouncyCastle.Crypto.Modes.Gcm;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Crypto.Modes
{
    partial class GcmSivBlockCipher
    {

        /// <inheritdoc/>
        public virtual int GetBlockSize()
        {
            return theCipher.GetBlockSize();
        }

        /**
        * check AEAD status.
        * @param pLen the aeadLength
        */
        private void CheckAeadStatus(int pLen)
        {
            /* Check we are initialised */
            if ((theFlags & INIT) == 0)
            {
                throw new InvalidOperationException("Cipher is not initialised");
            }

            /* Check AAD is allowed */
            if ((theFlags & AEAD_COMPLETE) != 0)
            {
                throw new InvalidOperationException("AEAD data cannot be processed after ordinary data");
            }

            /* Make sure that we haven't breached AEAD data limit */
            if (theAEADHasher.getBytesProcessed() > (ulong)(MAX_DATALEN - pLen))
                throw new InvalidOperationException("AEAD byte count exceeded");
        }

        /// <inheritdoc/>
        public virtual void ProcessAadBytes(ReadOnlySpan<byte> input)
        {
            /* Check that we can supply AEAD */
            CheckAeadStatus(input.Length);

            /* Process the aead */
            theAEADHasher.UpdateHash(input);
        }

        /// <inheritdoc/>
        public virtual int ProcessByte(byte input, Span<byte> output)
        {
            /* Check that we have initialised */
            CheckStatus(1);

            /* Store the data */
            if (forEncryption)
            {
                thePlain.WriteByte(input);
                theDataHasher.UpdateHash(input);
            }
            else
            {
                theEncData.WriteByte(input);
            }

            /* No data returned */
            return 0;
        }

        /// <inheritdoc/>
        public virtual int ProcessBytes(ReadOnlySpan<byte> input, Span<byte> output)
        {
            /* Check that we have initialised */
            CheckStatus(input.Length);

            /* Store the data */
            if (forEncryption)
            {
                thePlain.Write(input);
                theDataHasher.UpdateHash(input);
            }
            else
            {
                theEncData.Write(input);
            }

            /* No data returned */
            return 0;
        }
    }
}
