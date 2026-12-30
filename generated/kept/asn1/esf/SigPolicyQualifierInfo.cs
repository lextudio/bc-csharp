using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class SigPolicyQualifierInfo
    {

        /// <summary>Return an <see cref="SigPolicyQualifierInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SigPolicyQualifierInfo"/>.</returns>
        public static SigPolicyQualifierInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SigPolicyQualifierInfo(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="SigPolicyQualifierInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SigPolicyQualifierInfo"/>.</returns>
        public static SigPolicyQualifierInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SigPolicyQualifierInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the sig qualifier data.</summary>
        public Asn1Encodable SigQualifierData => sigQualifier;
    }
}
