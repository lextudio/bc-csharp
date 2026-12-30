using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class IetfAttrSyntax
    {

        /// <summary>Return an <see cref="IetfAttrSyntax"/> from a tagged object.</summary>
        /// <param name="obj">The tagged object.</param>
        /// <param name="isExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="IetfAttrSyntax"/>.</returns>
        public static IetfAttrSyntax GetInstance(Asn1TaggedObject obj, bool isExplicit)
        {
            return new IetfAttrSyntax(Asn1Sequence.GetInstance(obj, isExplicit));
        }

        /// <summary>Return an <see cref="IetfAttrSyntax"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="IetfAttrSyntax"/>.</returns>
        public static IetfAttrSyntax GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new IetfAttrSyntax(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
