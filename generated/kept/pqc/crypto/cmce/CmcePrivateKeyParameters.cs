using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Cmce
{
    partial class CmcePrivateKeyParameters
    {

        internal byte[] Delta => Arrays.CopyOfRange(privateKey, 0, 32);

        internal byte[] C => Arrays.CopyOfRange(privateKey, 32, 32 + 8);

        internal byte[] G => Arrays.CopyOfRange(privateKey, 40, 40 + Parameters.T * 2);

        internal byte[] Alpha => Arrays.CopyOfRange(privateKey, 40 + Parameters.T * 2, privateKey.Length - 32);

        internal byte[] S => Arrays.CopyOfRange(privateKey, privateKey.Length - 32, privateKey.Length);
    }
}
