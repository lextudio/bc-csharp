using System;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class PkiMessage
    {

        /// <summary>Return an <see cref="PkiMessage"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiMessage"/>.</returns>
        public static PkiMessage GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PkiMessage(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PkiMessage"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiMessage"/>.</returns>
        public static PkiMessage GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PkiMessage(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
