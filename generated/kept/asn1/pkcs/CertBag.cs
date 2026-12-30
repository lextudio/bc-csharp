using System;

namespace Org.BouncyCastle.Asn1.Pkcs
{
    partial class CertBag
    {

        /// <summary>Return an <see cref="CertBag"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertBag"/>.</returns>
        public static CertBag GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertBag(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CertBag"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertBag"/>.</returns>
        public static CertBag GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertBag(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the cert value encodable.</summary>
        public virtual Asn1Encodable CertValueEncodable => certValue;
    }
}
