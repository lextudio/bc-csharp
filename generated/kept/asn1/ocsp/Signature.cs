using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class Signature
    {

        /// <summary>Return an <see cref="Signature"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Signature"/>.</returns>
        public static Signature GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Signature(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the signature value.</summary>
        public DerBitString SignatureValue => signature;

        /// <summary>Return the signature octets.</summary>
        public byte[] GetSignatureOctets() => signature.GetOctets();
    }
}
