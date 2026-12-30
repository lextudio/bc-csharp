using System;

using Org.BouncyCastle.Asn1.Cmp;
using Org.BouncyCastle.Asn1.Cms;

namespace Org.BouncyCastle.Asn1.Tsp
{
    partial class TimeStampResp
    {

        /// <summary>Return an <see cref="TimeStampResp"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TimeStampResp"/>.</returns>
        public static TimeStampResp GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TimeStampResp(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="TimeStampResp"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TimeStampResp"/>.</returns>
        public static TimeStampResp GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TimeStampResp(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
