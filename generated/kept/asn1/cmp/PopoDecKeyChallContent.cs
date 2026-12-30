using System;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class PopoDecKeyChallContent
    {

        /// <summary>Return an <see cref="PopoDecKeyChallContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PopoDecKeyChallContent"/>.</returns>
        public static PopoDecKeyChallContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PopoDecKeyChallContent(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PopoDecKeyChallContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PopoDecKeyChallContent"/>.</returns>
        public static PopoDecKeyChallContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PopoDecKeyChallContent(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
