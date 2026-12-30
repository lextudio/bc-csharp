using System;

namespace Org.BouncyCastle.Asn1.Ess
{
    partial class ContentIdentifier
    {

        /// <summary>Return an <see cref="ContentIdentifier"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ContentIdentifier"/>.</returns>
        public static ContentIdentifier GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ContentIdentifier(Asn1OctetString.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="ContentIdentifier"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ContentIdentifier"/>.</returns>
        public static ContentIdentifier GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ContentIdentifier(Asn1OctetString.GetTagged(taggedObject, declaredExplicit));
    }
}
