using System;

using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;

namespace Org.BouncyCastle.Crypto.Generators
{
    partial class HkdfBytesGenerator
    {

        /**
         * Performs the extract part of the key derivation function.
         *
         * @param salt the salt to use
         * @param ikm  the input keying material
         * @return the PRK as KeyParameter
         */
        private KeyParameter Extract(byte[] salt, byte[] ikm)
        {
            if (salt == null)
            {
                // RFC 5869 sec. 2.2: when no salt is provided it defaults to HashLen zero octets,
                // where HashLen is the hash output length. hashLen is exactly that length
                // (hash.GetDigestSize()), which for an HMac also equals its GetMacSize().
                hMacHash.Init(new KeyParameter(new byte[hashLen]));
            }
            else
            {
                hMacHash.Init(new KeyParameter(salt));
            }

            hMacHash.BlockUpdate(ikm, 0, ikm.Length);

            byte[] prk = new byte[hashLen];
            hMacHash.DoFinal(prk, 0);
            return new KeyParameter(prk);
        }

        /// <inheritdoc/>
        public int GenerateBytes(Span<byte> output)
        {
            int length = output.Length;
            if (generatedBytes > 255 * hashLen - length)
                throw new DataLengthException("HKDF may only be used for 255 * HashLen bytes of output");

            int posInT = generatedBytes % hashLen;
            if (posInT != 0)
            {
                // copy what is left in the currentT (1..hash
                int toCopy = System.Math.Min(hashLen - posInT, output.Length);
                currentT.AsSpan(posInT, toCopy).CopyTo(output);
                generatedBytes += toCopy;
                output = output[toCopy..];
            }

            while (!output.IsEmpty)
            {
                ExpandNext();
                int toCopy = System.Math.Min(hashLen, output.Length);
                currentT.AsSpan(0, toCopy).CopyTo(output);
                generatedBytes += toCopy;
                output = output[toCopy..];
            }

            return length;
        }
    }
}
