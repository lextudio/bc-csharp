using System;

using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Utilities.Date;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class BinaryTime
    {

        /// <summary>Return an <see cref="BinaryTime"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="BinaryTime"/>.</returns>
        public static BinaryTime GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new BinaryTime(DerInteger.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="BinaryTime"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="BinaryTime"/>.</returns>
        public static BinaryTime GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new BinaryTime(DerInteger.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Convert the encoded value to a <see cref="DateTime"/>.</summary>
        /// <exception cref="ArithmeticException">
        /// If the seconds-since-epoch value cannot be represented in a <see cref="DateTime"/>.
        /// </exception>
        public DateTime DateTime {
        	get {
	            if (TryGetDateTime(out var dateTime))
	                return dateTime;

	            throw new ArithmeticException("BinaryTime out of DateTime range");
	        }
        }

        /// <summary>Convert the encoded value to a <see cref="DateTime"/>.</summary>
        /// <returns>
        /// <c>false</c> if the seconds-since-epoch value cannot be represented in a <see cref="DateTime"/>.
        /// </returns>
        public bool TryGetDateTime(out DateTime dateTime)
        {
            if (time.TryGetLongValueExact(out var seconds) && seconds <= long.MaxValue / 1000L)
            {
                dateTime = DateTimeUtilities.UnixMsToDateTime(seconds * 1000L);
                return true;
            }

            dateTime = default(DateTime);
            return false;
        }
    }
}
