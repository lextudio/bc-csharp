using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class Challenge
    {

        /// <summary>Return an <see cref="Challenge"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Challenge"/>.</returns>
        public static Challenge GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Challenge(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="Challenge"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Challenge"/>.</returns>
        public static Challenge GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Challenge(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the challenge value.</summary>
        public virtual Asn1OctetString ChallengeValue => challenge;
        partial class Rand
        {

            /// <summary>Return an <see cref="Rand"/> from a tagged object.</summary>
            /// <param name="taggedObject">The tagged object.</param>
            /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
            /// <returns>The <see cref="Rand"/>.</returns>
            public static Rand GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
                new Rand(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

            /// <summary>Return an <see cref="Rand"/> from a tagged object.</summary>
            /// <param name="taggedObject">The tagged object.</param>
            /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
            /// <returns>The <see cref="Rand"/>.</returns>
            public static Rand GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
                new Rand(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

            /// <summary>Gets the int val.</summary>
            public virtual DerInteger IntVal => integer;
        }
    }
}
