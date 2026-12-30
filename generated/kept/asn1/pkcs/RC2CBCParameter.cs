using System;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.Pkcs
{
    partial class RC2CbcParameter
    {

        /// <summary>Return an <see cref="RC2CbcParameter"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RC2CbcParameter"/>.</returns>
        public static RC2CbcParameter GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RC2CbcParameter(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="RC2CbcParameter"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RC2CbcParameter"/>.</returns>
        public static RC2CbcParameter GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RC2CbcParameter(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Return the IV.</summary>
        public byte[] GetIV() => Arrays.Clone(iv.GetOctets());
    }
}
