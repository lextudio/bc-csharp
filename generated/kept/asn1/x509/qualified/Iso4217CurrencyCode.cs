using System;

namespace Org.BouncyCastle.Asn1.X509.Qualified
{
    partial class Iso4217CurrencyCode
    {
        internal const int AlphabeticMaxSize = 3;
        internal const int NumericMinSize = 1;
        internal const int NumericMaxSize = 999;

        /// <summary>Return an <see cref="Iso4217CurrencyCode"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Iso4217CurrencyCode"/>.</returns>
        public static Iso4217CurrencyCode GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetInstanceChoice(taggedObject, declaredExplicit, GetInstance);

        /// <summary>Return an <see cref="Iso4217CurrencyCode"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="Iso4217CurrencyCode"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static Iso4217CurrencyCode GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is Iso4217CurrencyCode iso4217CurrencyCode)
                return iso4217CurrencyCode;

            DerPrintableString alphabetic = DerPrintableString.GetOptional(element);
            if (alphabetic != null)
                return new Iso4217CurrencyCode(alphabetic.GetString());

            DerInteger numeric = DerInteger.GetOptional(element);
            if (numeric != null)
                return new Iso4217CurrencyCode(numeric.IntValueExact);

            return null;
        }

        /// <summary>Return an <see cref="Iso4217CurrencyCode"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Iso4217CurrencyCode"/>.</returns>
        public static Iso4217CurrencyCode GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);
    }
}
