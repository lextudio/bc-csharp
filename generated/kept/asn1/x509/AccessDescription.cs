using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class AccessDescription
    {

        /// <summary>Return an <see cref="AccessDescription"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AccessDescription"/>.</returns>
        public static AccessDescription GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AccessDescription(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="AccessDescription"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AccessDescription"/>.</returns>
        public static AccessDescription GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AccessDescription(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
