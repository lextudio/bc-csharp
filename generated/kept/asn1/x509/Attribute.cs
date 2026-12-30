using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class AttributeX509
    {

        /// <summary>Return an <see cref="AttributeX509"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AttributeX509"/>.</returns>
        public static AttributeX509 GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AttributeX509(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="AttributeX509"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AttributeX509"/>.</returns>
        public static AttributeX509 GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AttributeX509(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
