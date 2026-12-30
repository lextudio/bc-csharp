using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class DhbmParameter
    {

        /// <summary>Return an <see cref="DhbmParameter"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DhbmParameter"/>.</returns>
        public static DhbmParameter GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new DhbmParameter(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="DhbmParameter"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DhbmParameter"/>.</returns>
        public static DhbmParameter GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new DhbmParameter(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
