using System;
using System.Text;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class DistributionPoint
    {

        /// <summary>Return an <see cref="DistributionPoint"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DistributionPoint"/>.</returns>
        public static DistributionPoint GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new DistributionPoint(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the distribution point name.</summary>
        public DistributionPointName DistributionPointName => distributionPoint;
    }
}
