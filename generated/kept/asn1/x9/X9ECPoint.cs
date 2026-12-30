using System;

using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.X9
{
    partial class X9ECPoint
    {

        /// <summary>Return the point encoding.</summary>
        public byte[] GetPointEncoding() => Arrays.Clone(encoding.GetOctets());

        private ECPoint CreatePoint() => c.DecodePoint(encoding.GetOctets());
    }
}
