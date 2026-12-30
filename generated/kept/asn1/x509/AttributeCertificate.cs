using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class AttributeCertificate
    {

        /// <summary>Return an <see cref="AttributeCertificate"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AttributeCertificate"/>.</returns>
        public static AttributeCertificate GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AttributeCertificate(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="AttributeCertificate"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AttributeCertificate"/>.</returns>
        public static AttributeCertificate GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AttributeCertificate(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Return the signature octets.</summary>
        public byte[] GetSignatureOctets() => signatureValue.GetOctets();
    }
}
