import pdfkit
from jinja2 import Environment, FileSystemLoader
from datetime import datetime
import os
from config import logger

class ReportGenerator:
    def __init__(self, template_dir="reports/templates"):
        self.env = Environment(loader=FileSystemLoader(template_dir))
        # Depending on OS, pdfkit needs path to wkhtmltopdf
        # For docker image python:3.13-slim with wkhtmltopdf installed via apt-get,
        # the path is typically /usr/bin/wkhtmltopdf. We can omit configuration if it's in PATH.
        self.options = {
            'page-size': 'A4',
            'margin-top': '0.75in',
            'margin-right': '0.75in',
            'margin-bottom': '0.75in',
            'margin-left': '0.75in',
            'encoding': "UTF-8",
            'no-outline': None
        }

    def generate_executive_report(self, data: dict, output_filename: str):
        try:
            template = self.env.get_template("executive_report.html")
            
            # Enrich data
            data['report_date'] = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
            
            html_content = template.render(**data)
            
            # Ensure output directory exists
            os.makedirs(os.path.dirname(output_filename), exist_ok=True)
            
            pdfkit.from_string(html_content, output_filename, options=self.options)
            logger.info(f"Successfully generated executive report: {output_filename}")
            return output_filename
        except Exception as e:
            logger.error(f"Failed to generate report: {e}")
            raise
