using System;

using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.Ess
{
    partial class EssCertID
    {

        /// <summary>Return an <see cref="EssCertID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EssCertID"/>.</returns>
        public static EssCertID GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new EssCertID(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="EssCertID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EssCertID"/>.</returns>
        public static EssCertID GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new EssCertID(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }

        /// <summary>Return the cert hash.</summary>
        public byte[] GetCertHash() => Arrays.Clone(certHash.GetOctets());
    }
}
