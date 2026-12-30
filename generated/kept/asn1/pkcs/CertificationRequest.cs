using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Pkcs
{
    partial class CertificationRequest
    {

        /// <summary>Return an <see cref="CertificationRequest"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertificationRequest"/>.</returns>
        public static CertificationRequest GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertificationRequest(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CertificationRequest"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertificationRequest"/>.</returns>
        public static CertificationRequest GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertificationRequest(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Return the signature octets.</summary>
        public byte[] GetSignatureOctets() => sigBits.GetOctets();
    }
}
