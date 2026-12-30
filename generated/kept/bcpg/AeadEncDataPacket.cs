using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg
{
    partial class AeadEncDataPacket
    {

        internal byte[] IV => iv;

        /// <summary>Create the additional authenticated data for an AEAD encrypted data packet.</summary>
        /// <param name="version">The packet version.</param>
        /// <param name="symAlgorithm">The symmetric key algorithm.</param>
        /// <param name="aeadAlgorithm">The AEAD algorithm.</param>
        /// <param name="chunkSize">The chunk size encoded as in the packet.</param>
        /// <returns>The additional data.</returns>
        public static byte[] CreateAAData(byte version, SymmetricKeyAlgorithmTag symAlgorithm,
            AeadAlgorithmTag aeadAlgorithm, int chunkSize)
        {
            byte[] aaData = new byte[5];
            aaData[0] = (byte)PacketTag.AeadEncData | 0xC0;
            aaData[1] = version;
            aaData[2] = (byte)symAlgorithm;
            aaData[3] = (byte)aeadAlgorithm;
            aaData[4] = (byte)chunkSize;
            return aaData;
        }

        /// <summary>Get the length of the initialization vector for an AEAD algorithm.</summary>
        /// <param name="aeadAlgorithm">The AEAD algorithm.</param>
        /// <returns>The length in bytes.</returns>
        [Obsolete("Use 'AeadUtilities.GetIVLength' instead")]
        public static int GetIVLength(AeadAlgorithmTag aeadAlgorithm) => AeadUtilities.GetIVLength(aeadAlgorithm);
    }
}
