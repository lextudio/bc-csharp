using System;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class ProtectedPart
    {

        /// <summary>Return an <see cref="ProtectedPart"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ProtectedPart"/>.</returns>
        public static ProtectedPart GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ProtectedPart(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="ProtectedPart"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ProtectedPart"/>.</returns>
        public static ProtectedPart GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ProtectedPart(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
