using System;

using Org.BouncyCastle.Asn1.Crmf;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class OobCertHash
    {

        /// <summary>Return an <see cref="OobCertHash"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OobCertHash"/>.</returns>
        public static OobCertHash GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OobCertHash(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="OobCertHash"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OobCertHash"/>.</returns>
        public static OobCertHash GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OobCertHash(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
