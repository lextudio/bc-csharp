using System;

namespace Org.BouncyCastle.Asn1.X9
{
    partial class DHDomainParameters
    {

        /// <summary>Return an <see cref="DHDomainParameters"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DHDomainParameters"/>.</returns>
        public static DHDomainParameters GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new DHDomainParameters(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
