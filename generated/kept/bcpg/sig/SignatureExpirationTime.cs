using System;

namespace Org.BouncyCastle.Bcpg.Sig
{
    partial class SignatureExpirationTime
    {

        private static byte[] VerifyData(byte[] data)
        {
            if (data.Length != 4)
                throw new ArgumentException("Malformed data length. Expected 4, got " + data.Length, nameof(data));

            return data;
        }
    }
}
