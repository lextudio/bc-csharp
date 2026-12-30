using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Saber
{
    partial class SaberEngine
    {

        public bool UsingAes => usingAes;
        public bool UsingEffectiveMasking => usingEffectiveMasking;
        public Symmetric Symmetric => symmetric;
        
        public int EQ => SABER_EQ;
        public int N => SABER_N;

        public int EP => SABER_EP;

        public int KeyBytes => SABER_KEYBYTES;

        public int L => SABER_L;

        public int ET => SABER_ET;

        public int PolyBytes => SABER_POLYBYTES;

        public int PolyVecBytes => SABER_POLYVECBYTES;

        public int SeedBytes => SABER_SEEDBYTES;

        public int PolyCoinBytes => SABER_POLYCOINBYTES;

        public int NoiseSeedBytes => SABER_NOISE_SEEDBYTES;

        public int MU => SABER_MU;


    }
}
