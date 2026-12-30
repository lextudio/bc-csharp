using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class X509CertificateStructure
    {

        /// <summary>Return an <see cref="X509CertificateStructure"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="X509CertificateStructure"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static X509CertificateStructure GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is X509CertificateStructure x509CertificateStructure)
                return x509CertificateStructure;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new X509CertificateStructure(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="X509CertificateStructure"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="X509CertificateStructure"/>.</returns>
        public static X509CertificateStructure GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new X509CertificateStructure(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Return the signature octets.</summary>
        public byte[] GetSignatureOctets() => sig.GetOctets();
    }
}
