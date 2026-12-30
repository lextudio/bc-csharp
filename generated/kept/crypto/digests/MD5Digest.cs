using System;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class MD5Digest
    {
        private const int DigestLength = 16;

        /*
        * F, G, H and I are the basic MD5 functions.
        */
        private static uint F(
            uint u,
            uint v,
            uint w)
        {
            return (u & v) | (~u & w);
        }

        private static uint G(
            uint u,
            uint v,
            uint w)
        {
            return (u & w) | (v & ~w);
        }

        private static uint H(
            uint u,
            uint v,
            uint w)
        {
            return u ^ v ^ w;
        }

        private static uint K(
            uint u,
            uint v,
            uint w)
        {
            return v ^ (u | ~w);
        }
    }
}
