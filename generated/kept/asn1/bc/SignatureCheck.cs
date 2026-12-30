using System;
using System.Collections.Generic;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.BC
{
    partial class SignatureCheck
    {

        /// <summary>Return an <see cref="SignatureCheck"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SignatureCheck"/>.</returns>
        public static SignatureCheck GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SignatureCheck(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="SignatureCheck"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SignatureCheck"/>.</returns>
        public static SignatureCheck GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SignatureCheck(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Return the certificates.</summary>
        public X509CertificateStructure[] GetCertificates() =>
            certificates?.MapElements(X509CertificateStructure.GetInstance);

        /// <summary>Return the algorithm identifier of the signature.</summary>
        /// <returns>The signature algorithm.</returns>
        public AlgorithmIdentifier SignatureAlgorithm() => signatureAlgorithm;

        /// <summary>Gets the signature value.</summary>
        public DerBitString SignatureValue => signatureValue;
    }
}
