using System;
using System.Globalization;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class Time
    {

        /// <summary>Return an <see cref="Time"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="Time"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static Time GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is Time time)
                return time;

            Asn1UtcTime utcTime = Asn1UtcTime.GetOptional(element);
            if (utcTime != null)
                return new Time(utcTime);

            Asn1GeneralizedTime generalizedTime = Asn1GeneralizedTime.GetOptional(element);
            if (generalizedTime != null)
                return new Time(generalizedTime);

            return null;
        }

        /// <summary>Return an <see cref="Time"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Time"/>.</returns>
        public static Time GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);

        /// <inheritdoc/>
        public override string ToString()
        {
            if (time is Asn1UtcTime utcTime)
                return utcTime.ToDateTime(2049).ToString(@"yyyyMMddHHmmssK", DateTimeFormatInfo.InvariantInfo);

            if (time is Asn1GeneralizedTime generalizedTime)
                return generalizedTime.ToDateTime().ToString(@"yyyyMMddHHmmss.FFFFFFFK", DateTimeFormatInfo.InvariantInfo);

            throw new InvalidOperationException();
        }
    }
}
