using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class PolicyQualifierInfo
    {

        /// <summary>Return an <see cref="PolicyQualifierInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PolicyQualifierInfo"/>.</returns>
        public static PolicyQualifierInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PolicyQualifierInfo(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PolicyQualifierInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PolicyQualifierInfo"/>.</returns>
        public static PolicyQualifierInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PolicyQualifierInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
