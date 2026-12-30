using System;

namespace Org.BouncyCastle.Pqc.Crypto.Ntru
{
    partial class NtruPrivateKeyParameters
    {
        public static NtruPrivateKeyParameters FromEncoding(NtruParameters parameters, byte[] encoding)
        {
            return new NtruPrivateKeyParameters(parameters, encoding);
        }
    }
}
