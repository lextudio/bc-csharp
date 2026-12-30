using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class DsaParameter
    {

        /// <summary>Return an <see cref="DsaParameter"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DsaParameter"/>.</returns>
        public static DsaParameter GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new DsaParameter(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
