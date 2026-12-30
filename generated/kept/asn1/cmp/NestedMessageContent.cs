using System;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class NestedMessageContent
    {

        /// <summary>Return an <see cref="NestedMessageContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="NestedMessageContent"/>.</returns>
        public static new NestedMessageContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new NestedMessageContent(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="NestedMessageContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="NestedMessageContent"/>.</returns>
        public static new NestedMessageContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new NestedMessageContent(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
