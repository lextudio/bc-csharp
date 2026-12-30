using System.IO;

namespace Org.BouncyCastle.Asn1
{
    partial class DLTaggedObjectParser
    {

        public override bool IsConstructed => m_constructed;

        public override Asn1Object ToAsn1Object()
        {
            try
            {
                return m_parser.LoadTaggedDL(TagClass, TagNo, m_constructed);
            }
            catch (IOException e)
            {
                throw new Asn1ParsingException(e.Message);
            }
        }
    }
}
