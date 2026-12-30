using System;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class PkiConfirmContent
    {

        /// <summary>Return an <see cref="PkiConfirmContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiConfirmContent"/>.</returns>
        public static PkiConfirmContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PkiConfirmContent(Asn1Null.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PkiConfirmContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiConfirmContent"/>.</returns>
        public static PkiConfirmContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PkiConfirmContent(Asn1Null.GetTagged(taggedObject, declaredExplicit));
    }
}
