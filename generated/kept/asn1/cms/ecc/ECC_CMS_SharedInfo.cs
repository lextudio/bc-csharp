using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cms.Ecc
{
    partial class ECC_CMS_SharedInfo
    {

        /// <summary>Return an <see cref="ECC_CMS_SharedInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ECC_CMS_SharedInfo"/>.</returns>
        public static ECC_CMS_SharedInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ECC_CMS_SharedInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
