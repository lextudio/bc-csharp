using System;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class TimeStampedData
    {

        /// <summary>Return an <see cref="TimeStampedData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TimeStampedData"/>.</returns>
        public static TimeStampedData GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TimeStampedData(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="TimeStampedData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TimeStampedData"/>.</returns>
        public static TimeStampedData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TimeStampedData(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
