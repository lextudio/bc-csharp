using System;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers.MLDsa
{
    partial class MLDsaEngine
    {
        internal const int N = 256;
        internal const int Q = 8380417;
        internal const int QInv = 58728449; // Q ^ (-1) mod 2 ^32
        internal const int D = 13;
        internal const int RootOfUnity = 1753;

        internal const int PolyT1PackedBytes = 320;
        internal const int PolyT0PackedBytes = 416;

        internal static byte[] CalculatePublicKeyHash(byte[] rho, byte[] encT1)
        {
            byte[] tr = new byte[TrBytes];

            ShakeDigest d = new ShakeDigest(256);
            d.BlockUpdate(rho, 0, rho.Length);
            d.BlockUpdate(encT1, 0, encT1.Length);
            d.OutputFinal(tr, 0, TrBytes);

            return tr;
        }

        internal void MsgRepBegin(ShakeDigest d, byte[] tr) => d.BlockUpdate(tr, 0, TrBytes);

        internal static ShakeDigest MsgRepCreateDigest() => new ShakeDigest(256);

        internal ShakeDigest MsgRepPreHash(byte[] tr, byte[] msg, int msgOff, int msgLen)
        {
            var d = MsgRepCreateDigest();
            MsgRepBegin(d, tr);
            d.BlockUpdate(msg, msgOff, msgLen);
            return d;
        }
    }
}
