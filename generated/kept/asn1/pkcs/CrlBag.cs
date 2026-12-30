using System;

namespace Org.BouncyCastle.Asn1.Pkcs
{
    partial class CrlBag
    {

        /// <summary>Return an <see cref="CrlBag"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlBag"/>.</returns>
        public static CrlBag GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CrlBag(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CrlBag"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlBag"/>.</returns>
        public static CrlBag GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CrlBag(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
