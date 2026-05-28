---
id: XXE
severity_max: CRITICAL
applies_to: all
---

# XML External Entity (XXE)

## Intent

Parser XML xử lý input user (L1) với **external entity / DTD bật** → attacker nhúng entity trỏ tới file hệ thống hoặc URL nội bộ:

```xml
<?xml version="1.0"?>
<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>
<r>&x;</r>
```

→ **đọc file (`/etc/passwd`, source code, key), SSRF (gọi `http://169.254.169.254`), DoS (billion laughs), thậm chí RCE** (PHP `expect://`, Java gadget). Vẫn rất phổ biến ở Java/.NET/PHP/Python vì nhiều parser **mặc định bật** entity resolution.

Vibe code dính khi app nhận upload/đẩy XML (SOAP, SAML, RSS, SVG, docx/xlsx, sitemap) và parse bằng config mặc định.

## Khi nào CRITICAL

- L1 XML (request body, file upload, SAML response, SVG) parse với DTD/external entity bật
- Parser có thể đọc file / fetch URL: Java `DocumentBuilderFactory`/`SAXParser`/`XMLInputFactory` không `setFeature(disallow-doctype)`, .NET `XmlDocument`/`XmlTextReader` với `DtdProcessing.Parse` + `XmlResolver`, PHP `libxml` với `LIBXML_NOENT`/`libxml_disable_entity_loader(false)`, Python `lxml` `resolve_entities=True`
- SVG/Office upload parse server-side

## Khi nào HIGH (giảm cấp)

- Parser bật DTD nhưng external entity bị chặn (chỉ còn DoS billion-laughs)
- Input XML chỉ từ nguồn L3/L4 (file config nội bộ)
- Đã giới hạn entity expansion nhưng chưa tắt hẳn

## Cách reasoning (KHÔNG pattern-match thuần)

1. **Grep** XML parser: `DocumentBuilderFactory`, `SAXParser`, `XMLInputFactory`, `XmlDocument`, `XmlReader`, `simplexml_load`, `DOMDocument`, `lxml.etree`, `xml.dom`, `xml.sax`, `xmlrpc`
2. **Read**: input XML từ đâu? Có phải L1 (body/upload)?
3. **Trace** cấu hình parser:
   - Java: có `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` không? Có tắt external-general/parameter-entities không?
   - .NET: `DtdProcessing = Prohibit`? `XmlResolver = null`?
   - PHP: có `LIBXML_NOENT`/`LIBXML_DTDLOAD` (BẬT = nguy)? `libxml_disable_entity_loader`?
   - Python: dùng `defusedxml` chưa? `lxml` có `resolve_entities=False`, `no_network=True`?
4. Flag CRITICAL khi L1 XML → parser bật entity/DTD, có khả năng đọc file/SSRF

## Search patterns (gợi ý — KHÔNG chạy literal, dùng Grep tool)

### Java
```
DocumentBuilderFactory\.newInstance
SAXParserFactory\.newInstance
XMLInputFactory\.newInstance
TransformerFactory\.newInstance
# Cờ ĐỎ nếu KHÔNG thấy setFeature disallow-doctype-decl / FEATURE_SECURE_PROCESSING
```

### .NET / C#
```
new\s+XmlDocument
new\s+XmlTextReader
DtdProcessing\.Parse
XmlReaderSettings           # check DtdProcessing + XmlResolver
```

### PHP
```
simplexml_load_string\s*\(.*LIBXML_NOENT
DOMDocument.*->load.*LIBXML_(NOENT|DTDLOAD)
libxml_disable_entity_loader\s*\(\s*false
simplexml_load_file\s*\(\s*\$_
```

### Python
```
lxml\.etree\.(parse|fromstring|XMLParser)
xml\.dom\.minidom\.parse
xml\.sax\.|xml\.etree\.ElementTree
xmlrpc\.|pulldom
# An toàn nếu dùng: defusedxml
```

## Examples

### CRITICAL — flag

```java
// Java — config mặc định, không tắt DOCTYPE
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
DocumentBuilder db = dbf.newDocumentBuilder();
Document doc = db.parse(request.getInputStream());   // L1 XML body
// Exploit: DOCTYPE entity SYSTEM "file:///etc/passwd"
```

```php
<?php
// PHP — bật NOENT (resolve entity)
$xml = simplexml_load_string($_POST['xml'], 'SimpleXMLElement', LIBXML_NOENT);
// Exploit: file:///, php://filter, expect://id
```

```python
# Python — lxml resolve entities
from lxml import etree
parser = etree.XMLParser(resolve_entities=True, no_network=False)
root = etree.fromstring(request.data, parser)        # L1
```

### NOT critical — không flag (hoặc downgrade)

```java
// Tắt DOCTYPE + secure processing — SAFE
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
```

```python
# defusedxml — an toàn theo thiết kế
from defusedxml.ElementTree import fromstring
root = fromstring(request.data)
```

```csharp
// .NET — chặn DTD
var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
using var reader = XmlReader.Create(stream, settings);
```

## Fix recommendation

1. **Tắt DTD / external entity** ngay tại parser (cách chắc nhất):
   - Java: `dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`
   - .NET: `DtdProcessing = Prohibit; XmlResolver = null`
   - PHP: KHÔNG dùng `LIBXML_NOENT`; PHP < 8.0 thêm `libxml_disable_entity_loader(true)`
   - Python: dùng **`defusedxml`** thay `lxml`/`xml.*` trực tiếp; nếu lxml: `XMLParser(resolve_entities=False, no_network=True)`
2. **Ưu tiên JSON** thay XML nếu không bắt buộc.
3. **Validate schema (XSD)** sau khi đã tắt entity — không thay thế việc tắt entity.
4. **SVG/Office upload**: sanitize hoặc xử lý trong sandbox, tắt network cho parser.
5. **Defense in depth**: app least privilege, egress firewall chặn metadata endpoint (chống SSRF qua XXE).

## Cross-references

- Rule `09-ssrf`: XXE là một vector SSRF (entity SYSTEM "http://...")
- Rule `10-path-traversal`: XXE đọc file tùy ý = arbitrary file read
- Rule `08-insecure-deserialization`: cùng họ "parse untrusted data → code/IO ngoài ý muốn"
