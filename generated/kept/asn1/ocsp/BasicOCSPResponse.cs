using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class BasicOcspResponse
    {

        /// <summary>Return an <see cref="BasicOcspResponse"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="BasicOcspResponse"/>.</returns>
        public static BasicOcspResponse GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new BasicOcspResponse(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Return the signature octets.</summary>
        public byte[] GetSignatureOctets() => signature.GetOctets();
    }
}
