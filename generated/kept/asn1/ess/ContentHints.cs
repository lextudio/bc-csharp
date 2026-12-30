using System;

namespace Org.BouncyCastle.Asn1.Ess
{
    partial class ContentHints
    {

        /// <summary>Return an <see cref="ContentHints"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ContentHints"/>.</returns>
        public static ContentHints GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ContentHints(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="ContentHints"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ContentHints"/>.</returns>
        public static ContentHints GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ContentHints(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
