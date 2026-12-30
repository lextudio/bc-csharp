using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class SignerInfo
    {

        /// <summary>Return an <see cref="SignerInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SignerInfo"/>.</returns>
        public static SignerInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SignerInfo(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="SignerInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SignerInfo"/>.</returns>
        public static SignerInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SignerInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the signature.</summary>
        public Asn1OctetString Signature => encryptedDigest;

        /// <summary>Gets the signature algorithm.</summary>
        public AlgorithmIdentifier SignatureAlgorithm => digEncryptionAlgorithm;

        /// <summary>Gets the signed attrs.</summary>
        public Asn1Set SignedAttrs => authenticatedAttributes;

        /// <summary>Gets the signer ID.</summary>
        public SignerIdentifier SignerID => sid;

        /// <summary>Gets the unsigned attrs.</summary>
        public Asn1Set UnsignedAttrs => unauthenticatedAttributes;
    }
}
