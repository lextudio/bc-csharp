using System;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class KeyRecRepContent
    {

        /// <summary>Return an <see cref="KeyRecRepContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="KeyRecRepContent"/>.</returns>
        public static KeyRecRepContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new KeyRecRepContent(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="KeyRecRepContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="KeyRecRepContent"/>.</returns>
        public static KeyRecRepContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new KeyRecRepContent(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
