using System;

using Org.BouncyCastle.Asn1.Cms;

namespace Org.BouncyCastle.Asn1.Microsoft
{
    partial class TimeStampRequest
    {

        /// <summary>Return an <see cref="TimeStampRequest"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TimeStampRequest"/>.</returns>
        public static TimeStampRequest GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TimeStampRequest(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="TimeStampRequest"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TimeStampRequest"/>.</returns>
        public static TimeStampRequest GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TimeStampRequest(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
