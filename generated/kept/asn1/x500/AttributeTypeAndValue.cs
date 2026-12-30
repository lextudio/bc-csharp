using System;

namespace Org.BouncyCastle.Asn1.X500
{
    partial class AttributeTypeAndValue
    {

        /// <summary>Return an <see cref="AttributeTypeAndValue"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AttributeTypeAndValue"/>.</returns>
        public static AttributeTypeAndValue GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AttributeTypeAndValue(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="AttributeTypeAndValue"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AttributeTypeAndValue"/>.</returns>
        public static AttributeTypeAndValue GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AttributeTypeAndValue(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
