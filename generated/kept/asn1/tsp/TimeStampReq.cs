using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Tsp
{
    partial class TimeStampReq
    {

        /// <summary>Return an <see cref="TimeStampReq"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TimeStampReq"/>.</returns>
        public static TimeStampReq GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TimeStampReq(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="TimeStampReq"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TimeStampReq"/>.</returns>
        public static TimeStampReq GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TimeStampReq(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
