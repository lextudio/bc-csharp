using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class TimeStampAndCrl
    {

        /// <summary>Return an <see cref="TimeStampAndCrl"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TimeStampAndCrl"/>.</returns>
        public static TimeStampAndCrl GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TimeStampAndCrl(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="TimeStampAndCrl"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TimeStampAndCrl"/>.</returns>
        public static TimeStampAndCrl GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TimeStampAndCrl(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
