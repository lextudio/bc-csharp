using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg
{
    partial class RevocationKey
    {

        private static byte[] CreateData(RevocationKeyTag signatureClass, PublicKeyAlgorithmTag keyAlgorithm,
            byte[] fingerprint)
        {
            byte[] data = new byte[2 + fingerprint.Length];
            data[0] = (byte)signatureClass;
            data[1] = (byte)keyAlgorithm;
            Array.Copy(fingerprint, 0, data, 2, fingerprint.Length);
            return data;
        }
    }
}
