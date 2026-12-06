import unittest
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app import app

class TestInfoPages(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def _extract_nav_html(self, html):
        start = html.find('<nav class="main-nav"')
        end = html.find('</nav>', start)
        self.assertNotEqual(start, -1)
        self.assertNotEqual(end, -1)
        return html[start:end + len('</nav>')]

    def test_01_compact_top_nav_and_about_directory(self):
        """Top navigation shows only About, Local Processing, Engine Config, New Scan; /about lists all 6 rows in order."""
        res = self.client.get('/')
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        nav_html = self._extract_nav_html(html)

        # Top nav includes the 4 required items in order
        about_pos = nav_html.find('href="/about"')
        local_pos = nav_html.find('>Local Processing<')
        engine_pos = nav_html.find('>Engine Config<')
        scan_pos = nav_html.find('>New Scan<')
        self.assertTrue(0 <= about_pos < local_pos < engine_pos < scan_pos)

        # Six section links are moved out of top nav
        for slug in ['/problem-statement', '/proposed-solution', '/objectives', '/architecture-design', '/extension', '/next-milestones']:
            self.assertNotIn(f'href="{slug}"', nav_html)

        # /about directory shows all 6 horizontal clickable rows in exact order
        about_res = self.client.get('/about')
        self.assertEqual(about_res.status_code, 200)
        about_html = about_res.get_data(as_text=True)
        ordered_items = [
            ('href="/problem-statement"', 'Problem Statement'),
            ('href="/proposed-solution"', 'Proposed Solution'),
            ('href="/objectives"', 'Objectives'),
            ('href="/architecture-design"', 'Architecture Design'),
            ('href="/extension"', 'Browser Extension'),
            ('href="/next-milestones"', 'Next Milestones'),
        ]
        last_idx = -1
        for href, label in ordered_items:
            idx = about_html.find(href)
            self.assertGreater(idx, last_idx, f"{label} missing or out of order on /about")
            self.assertIn(label, about_html)
            last_idx = idx

    def test_02_problem_statement_page(self):
        """Problem Statement page loads successfully with active About nav highlight and content."""
        res = self.client.get('/problem-statement')
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertIn('href="/about" class="nav-page-link nav-about-link active"', html)
        self.assertIn('href="/about" class="breadcrumb-link"', html)
        # Verify core problem statement content
        self.assertIn('Accidental Exposure of Sensitive Information During', html)
        self.assertIn('Digital File Sharing', html)
        self.assertIn("In today's digital world, people frequently share documents, images and other files through email, messaging platforms and online services without realizing that these files may contain sensitive personal information. Details such as phone numbers, email addresses, identification numbers, home addresses and hidden document metadata can be unintentionally exposed, creating privacy and security risks.", html)
        self.assertIn('The core problem is the lack of an accessible, user-friendly solution that can identify potentially sensitive information across digital files and help individuals protect their privacy before sharing them through different platforms.', html)
        # Verify return link
        self.assertIn('href="/"', html)

    def test_03_proposed_solution_page(self):
        """Proposed Solution page loads successfully with the 4 core actions."""
        res = self.client.get('/proposed-solution')
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertIn('href="/about" class="nav-page-link nav-about-link active"', html)
        self.assertIn('href="/about" class="breadcrumb-link"', html)
        # Verify core proposed solution content
        self.assertIn('ShareSafe is a privacy protection solution designed to help users identify and protect sensitive personal information before sharing digital content.', html)
        self.assertIn('ShareSafe Web Studio', html)
        self.assertIn('ShareSafe Browser Extension', html)
        self.assertIn('How They Work Together', html)
        self.assertIn('Blur', html)
        self.assertIn('Blur sensitive information while retaining the surrounding content.', html)
        self.assertIn('Hide', html)
        self.assertIn('Conceal selected information from view.', html)
        self.assertIn('Remove', html)
        self.assertIn('Permanently redact sensitive information from the file.', html)
        self.assertIn('Keep', html)
        self.assertIn('Retain the information if the user considers it safe to share.', html)
        self.assertIn('After making the necessary changes, users can generate and download a safer version of their original file.', html)
        self.assertIn('ShareSafe aims to make privacy protection a conscious step before every file is shared.', html)

    def test_04_objectives_page(self):
        """Objectives page loads successfully with exactly the three specified objectives."""
        res = self.client.get('/objectives')
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertIn('href="/about" class="nav-page-link nav-about-link active"', html)
        self.assertIn('href="/about" class="breadcrumb-link"', html)
        # Verify Objectives vs Features distinction
        self.assertIn('Do not confuse objectives with features', html)
        # Verify all 3 specified objectives
        self.assertIn('Minimise Accidental Information Exposure', html)
        self.assertIn('To reduce the possibility of unintended disclosure of personal and confidential information during digital file sharing', html)
        self.assertIn('Promote Privacy Awareness and Informed Decision-Making', html)
        self.assertIn("To improve users' understanding of digital privacy by helping them recognise the potential consequences", html)
        self.assertIn('Encourage Context-Aware and Responsible File Sharing', html)
        self.assertIn('To establish a more responsible approach to sharing digital information by ensuring that privacy decisions consider the purpose, recipient and intended audience of a file.', html)

    def test_05_architecture_design_page(self):
        """Architecture Design page loads with original detailed Mermaid diagram and simplified sections."""
        res = self.client.get('/architecture-design')
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertIn('href="/about" class="nav-page-link nav-about-link active"', html)
        self.assertIn('href="/about" class="breadcrumb-link"', html)
        # Verify five-stage architecture and core sections
        self.assertIn('File Upload and Input Processing', html)
        self.assertIn('Text Extraction and Sensitive Information Detection', html)
        self.assertIn('Privacy Risk Review', html)
        self.assertIn('Redaction and Metadata Sanitisation', html)
        self.assertIn('Protected Export', html)
        self.assertIn('Component Breakdown', html)
        self.assertIn('Unified Web + Browser Extension Architecture', html)
        self.assertIn('Technology Stack', html)
        self.assertIn('Frontend', html)
        self.assertIn('Backend', html)
        # Verify detailed Mermaid diagram container and subgraphs
        self.assertIn('class="mermaid"', html)
        self.assertIn('subgraph Ingestion', html)
        self.assertIn('subgraph ExportProof', html)

    def test_06_next_milestones_page(self):
        """Next Milestones page loads with all 9 milestones and long-term vision."""
        res = self.client.get('/next-milestones')
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertIn('href="/about" class="nav-page-link nav-about-link active"', html)
        self.assertIn('href="/about" class="breadcrumb-link"', html)
        # Verify all 9 milestones
        self.assertIn('Browser Extension Development', html)
        self.assertIn('Integration with Supported Platforms', html)
        self.assertIn('Automated Privacy Screening', html)
        self.assertIn('Improved Context-Aware Recommendations', html)
        self.assertIn('Testing, Optimisation and Expansion', html)
        self.assertIn('API Development and Integration', html)
        self.assertIn('Mobile Application Development', html)
        self.assertIn('Cross-Platform Expansion and Deployment', html)
        self.assertIn('Multilingual Detection and Redaction Support', html)
        self.assertIn('Planned', html)
        self.assertIn('Future Development', html)
        # Verify Long-Term Vision
        self.assertIn('Long-Term Vision', html)
        self.assertIn('Transform ShareSafe from a standalone web application into an integrated privacy protection tool', html)

    def test_07_refresh_and_direct_navigation(self):
        """About directory and all six section pages are directly accessible via URL and refresh cleanly."""
        pages = [
            '/about',
            '/problem-statement',
            '/proposed-solution',
            '/objectives',
            '/architecture-design',
            '/extension',
            '/next-milestones'
        ]
        for url in pages:
            r1 = self.client.get(url)
            self.assertEqual(r1.status_code, 200)
            r2 = self.client.get(url)
            self.assertEqual(r2.status_code, 200)
            self.assertEqual(len(r1.get_data()), len(r2.get_data()))

    def test_08_about_active_state(self):
        """About nav item is active on /about and all six subpages, and inactive on /."""
        home_html = self.client.get('/').get_data(as_text=True)
        self.assertIn('href="/about" class="nav-page-link nav-about-link "', home_html)
        self.assertNotIn('href="/about" class="nav-page-link nav-about-link active"', home_html)

        for route in ['/about', '/problem-statement', '/proposed-solution', '/objectives', '/architecture-design', '/extension', '/next-milestones']:
            html = self.client.get(route).get_data(as_text=True)
            self.assertIn('href="/about" class="nav-page-link nav-about-link active"', html)

if __name__ == '__main__':
    unittest.main()
