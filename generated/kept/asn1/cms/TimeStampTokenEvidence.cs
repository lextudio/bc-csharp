using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class TimeStampTokenEvidence
    {

        /// <summary>Return an <see cref="TimeStampTokenEvidence"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TimeStampTokenEvidence"/>.</returns>
        public static TimeStampTokenEvidence GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TimeStampTokenEvidence(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
