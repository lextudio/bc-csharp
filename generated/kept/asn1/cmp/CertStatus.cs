using System;

using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class CertStatus
    {

        /// <summary>Return an <see cref="CertStatus"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertStatus"/>.</returns>
        public static CertStatus GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertStatus(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CertStatus"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertStatus"/>.</returns>
        public static CertStatus GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertStatus(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
