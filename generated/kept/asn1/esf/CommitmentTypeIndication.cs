using System;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class CommitmentTypeIndication
    {

        /// <summary>Return an <see cref="CommitmentTypeIndication"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CommitmentTypeIndication"/>.</returns>
        public static CommitmentTypeIndication GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new CommitmentTypeIndication(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="CommitmentTypeIndication"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CommitmentTypeIndication"/>.</returns>
        public static CommitmentTypeIndication GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new CommitmentTypeIndication(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
