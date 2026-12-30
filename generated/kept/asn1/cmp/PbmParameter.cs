using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class PbmParameter
    {

        /// <summary>Return an <see cref="PbmParameter"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PbmParameter"/>.</returns>
        public static PbmParameter GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PbmParameter(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PbmParameter"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PbmParameter"/>.</returns>
        public static PbmParameter GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PbmParameter(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
