using System;
using System.Text;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class IssuingDistributionPoint
    {

        /// <summary>Return an <see cref="IssuingDistributionPoint"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="IssuingDistributionPoint"/>.</returns>
        public static IssuingDistributionPoint GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new IssuingDistributionPoint(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
