using System;

using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Operators.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.Ess
{
    partial class EssCertIDv2
    {
        private static readonly AlgorithmIdentifier DefaultHashAlgorithm =
            DefaultDigestAlgorithmFinder.Instance.Find(NistObjectIdentifiers.IdSha256);
        private static readonly AlgorithmIdentifier V1HashAlgorithm =
            new AlgorithmIdentifier(OiwObjectIdentifiers.IdSha1);

        /// <summary>Return an <see cref="EssCertIDv2"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EssCertIDv2"/>.</returns>
        public static EssCertIDv2 GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new EssCertIDv2(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="EssCertIDv2"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EssCertIDv2"/>.</returns>
        public static EssCertIDv2 GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new EssCertIDv2(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Return the cert hash.</summary>
        public byte[] GetCertHash() => Arrays.Clone(certHash.GetOctets());
    }
}
