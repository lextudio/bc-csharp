using System;
using System.Text;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class GeneralNames
    {

        /// <summary>Return an <see cref="GeneralNames"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="GeneralNames"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static GeneralNames GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is GeneralNames generalNames)
                return generalNames;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new GeneralNames(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="GeneralNames"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="GeneralNames"/>.</returns>
        public static GeneralNames GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new GeneralNames(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the count.</summary>
        public int Count => names.Length;
    }
}
