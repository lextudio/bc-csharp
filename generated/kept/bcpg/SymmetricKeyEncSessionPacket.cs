using System;
using System.IO;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg
{
    partial class SymmetricKeyEncSessionPacket
    {

        /// <summary>Create the additional authenticated data for a packet.</summary>
        /// <param name="version">The packet version.</param>
        /// <param name="encAlgorithm">The symmetric key algorithm.</param>
        /// <param name="aeadAlgorithm">The AEAD algorithm.</param>
        /// <returns>The additional data.</returns>
        public static byte[] CreateAAData(byte version, SymmetricKeyAlgorithmTag encAlgorithm,
            AeadAlgorithmTag aeadAlgorithm)
        {
            byte[] aaData = new byte[4];
            aaData[0] = (byte)PacketTag.SymmetricKeyEncryptedSessionKey | 0xC0;
            aaData[1] = version;
            aaData[2] = (byte)encAlgorithm;
            aaData[3] = (byte)aeadAlgorithm;
            return aaData;
        }
    }
}
