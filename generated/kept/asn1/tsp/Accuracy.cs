using System;

namespace Org.BouncyCastle.Asn1.Tsp
{
    partial class Accuracy
    {

        /// <summary>Return an <see cref="Accuracy"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="Accuracy"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static Accuracy GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is Accuracy accuracy)
                return accuracy;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new Accuracy(asn1Sequence);

            return null;
        }
    }
}
