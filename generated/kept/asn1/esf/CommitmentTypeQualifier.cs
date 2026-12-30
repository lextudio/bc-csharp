using System;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class CommitmentTypeQualifier
    {

        /// <summary>Return an <see cref="CommitmentTypeQualifier"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CommitmentTypeQualifier"/>.</returns>
        public static CommitmentTypeQualifier GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new CommitmentTypeQualifier(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="CommitmentTypeQualifier"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CommitmentTypeQualifier"/>.</returns>
        public static CommitmentTypeQualifier GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new CommitmentTypeQualifier(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }

        /// <summary>Gets the qualifier data.</summary>
        public Asn1Encodable QualifierData => qualifier;
    }
}
