/* =========================================================================
   DOCX pentest report generation (docx.js 7).  Data comes from localStorage
   (list_vuln, project_name, pentester, dateFrom, dateTo).
   ========================================================================= */
async function generateDocx(lang) {
    lang = lang === 'FR' ? 'FR' : 'EN';
    const today = new Date().toISOString().split('T')[0];
    const project = {
        name: PH.store.raw('project_name') || 'Project',
        pentester: PH.store.raw('pentester') || 'Pentester',
        dateFrom: PH.store.raw('dateFrom') || today,
        dateTo: PH.store.raw('dateTo') || today,
    };
    const frDate = function (d) { return String(d).split('T')[0].split('-').reverse().join('/'); };

    const list_vuln = (PH.store.get('list_vuln', []) || []).map(function (v) {
        const vuln = Object.assign({}, v);
        vuln.poc = Array.isArray(vuln.poc) ? vuln.poc : [];
        ['name', 'description', 'steps', 'impacts', 'recommandation'].forEach(function (k) { vuln[k] = String(vuln[k] == null ? '' : vuln[k]); });
        if (vuln.score === undefined || vuln.score === null) vuln.score = '';
        if (vuln.score !== '') {
            // Labels and colours are recomputed in the report language from the CVSS vector.
            const ev = CvssRisk.evaluate(vuln.cvss, lang);
            const part = function (key) {
                if (ev.complete) return { label: ev[key].label, color: CvssRisk.LEVEL_HEX[ev[key].level] };
                const text = String(vuln[key] || '');
                const level = CvssRisk.levelFromText(text);
                return { label: text.replace(/\s+-?[\d.]+$/, ''), color: level >= 0 ? CvssRisk.LEVEL_HEX[level] : '6B7280' };
            };
            vuln._expl = part('exploitability');
            vuln._impact = part('impact');
            vuln._risk = part('risk');
            vuln._graph = ev.complete ? CvssRisk.radarImage(ev, lang, 360) : vuln.cvss_graph;
        }
        return vuln;
    });
    const scored = list_vuln.filter(vuln => vuln.score !== "");

    const report_lng = {
        "FR": {
            "report_name": "Audit de sécurité de " + project.name,
            "report_page_of": " sur ",
            "report_summary": "Synthèse",
            "report_summary_text": "L'audit de sécurité de " + project.name + " a été réalisé par l'équipe de sécurité du " + frDate(project.dateFrom) + " au " + frDate(project.dateTo) + ". Le rapport suivant contient la liste des vulnérabilités trouvées lors de l'audit, leur description, leur évaluation du risque et les étapes pour les reproduire. Le rapport contient également la preuve de concept de chaque vulnérabilité.",
            "report_summary_text2": "L'audit comporte " + scored.length + " vulnérabilités, dont " + scored.filter(vuln => parseFloat(vuln.score) >= 7).length + " vulnérabilités avec un risque supérieur ou égal à \"élevé\". Les vulnérabilités sont classées en fonction de leur score de risque.",
            "report_vuln": "Vulnérabilités",
            "report_vuln_list": "Liste des vulnérabilités : ",
            "report_vuln_description": "Description : ",
            "report_vuln_steps": "Étapes pour reproduire : ",
            "report_vuln_impacts": "Impacts : ",
            "report_vuln_evaluation": "Evaluation du risque : ",
            "report_vuln_exploitability": "Exploitabilité",
            "report_vuln_impact": "Impact",
            "report_vuln_risk": "Risque",
            "report_vuln_recommandation": "Recommandations : ",
            "metrics_submetrics_img": "./assets/images/sub_metrics_FR.png",
            "metrics_resulting_risk_img": "./assets/images/resulting_risk_FR.png",
            "metrics_title": "Evaluation du risque",
            "metrics_submetrics": "Sous-métriques",
            "metrics_resulting_risk": "Risque résultant",
            "cvss_title": "Evaluation basée sur le CVSS v3",
            "cvss_text": "CVSS v3 est la troisième version du \"Common Vulnerability Scoring System\" développé par le \"Forum of Incident Response Security Teams\".",
            "cvss_text2": "Ce score fournit une note entre 0 et 10, calculée à partir de critères d'exploitabilité et d'impact pour les vulnérabilités.",
            "cvss_text3": "Le standard peut être consulté sur : https://www.first.org/cvss/specification-document",
        },
        "EN": {
            "report_name": "Pentest report of " + project.name,
            "report_page_of": " of ",
            "report_summary": "Summary",
            "report_summary_text": "The security audit of " + project.name + " has been conducted by the security team from " + project.dateFrom + " to " + project.dateTo + ". The following report contains the list of vulnerabilities found during the audit, their description, their risk evaluation and the steps to reproduce them. The report also contains the proof of concept of each vulnerability.",
            "report_summary_text2": "The audit consists of " + scored.length + " vulnerabilities, including " + scored.filter(vuln => parseFloat(vuln.score) >= 7).length + " vulnerabilities with a risk greater than or equal to high. The vulnerabilities are classified according to their risk score.",
            "report_vuln": "Vulnerabilities",
            "report_vuln_list": "List of vulnerabilities",
            "report_vuln_description": "Description: ",
            "report_vuln_steps": "Steps to reproduce: ",
            "report_vuln_impacts": "Impacts: ",
            "report_vuln_evaluation": "Risk evaluation: ",
            "report_vuln_exploitability": "Exploitability",
            "report_vuln_impact": "Impact",
            "report_vuln_risk": "Risk",
            "report_vuln_recommandation": "Recommendations: ",
            "metrics_submetrics_img": "./assets/images/sub_metrics_EN.png",
            "metrics_resulting_risk_img": "./assets/images/resulting_risk_EN.png",
            "metrics_title": "Risk evaluation",
            "metrics_submetrics": "Submetrics",
            "metrics_resulting_risk": "Resulting risk",
            "cvss_title": "CVSS v3 evaluation",
            "cvss_text": "CVSS v3 is the third version of the \"Common Vulnerability Scoring System\" developed by the \"Forum of Incident Response Security Teams\".",
            "cvss_text2": "This score provides a rating between 0 and 10, calculated from exploitability and impact criteria for vulnerabilities.",
            "cvss_text3": "The standard can be consulted at: https://www.first.org/cvss/specification-document",
        }
    };

    var report = report_lng[lang];

    var doc = new docx.Document({
        styles: {
            default: {
                document: {
                    run: {
                        font: "Arial",
                    },
                    paragraph: {
                        font: "Arial",
                    },
                }
            }
        },
        sections: [{
            properties: {
                type: docx.SectionType.CONTINUOUS,
            },
            footers: {
                default: new docx.Footer({
                    children: [
                        new docx.Paragraph({
                            alignment: docx.AlignmentType.CENTER,
                            children: [
                                new docx.TextRun(report.report_name),
                                new docx.TextRun({
                                    children: [" Page ", docx.PageNumber.CURRENT],
                                }),
                                new docx.TextRun({
                                    children: [report.report_page_of, docx.PageNumber.TOTAL_PAGES],
                                }),
                            ],
                        }),
                    ],
                }),
            },
            children: [
                new docx.Paragraph({
                    children: [
                        new docx.TextRun(report.report_name),
                    ],
                    heading: docx.HeadingLevel.TITLE,
                    alignment: docx.AlignmentType.CENTER,
                }),
                new docx.Paragraph({}),
                new docx.Paragraph({
                    children: [
                        new docx.TextRun(
                            {
                                text: report.report_summary,
                            }),
                    ],
                    heading: docx.HeadingLevel.HEADING_1,
                }),
                new docx.Paragraph({
                    children: [
                        new docx.TextRun(
                            {
                                text: report.report_summary_text,
                                break: 1
                            }),
                        new docx.TextRun(
                            {
                                text: report.report_summary_text2,
                                break: 1
                            }),
                    ],
                }),
                new docx.Paragraph({}),
            ],
        }],
    });
    // add the list of vuln >= high
    list_vuln.forEach(vuln => {
        if (vuln.score !== "" && parseFloat(vuln.score) >= 7) {
            doc.addSection({
                properties: { type: docx.SectionType.CONTINUOUS, },
                children: [
                    new docx.Paragraph({
                        children: [
                            new docx.TextRun(
                                {
                                    text: vuln.name,
                                    underline: {},
                                    allCaps: true,
                                    color: "#6c7ae0"
                                }
                            ),
                            new docx.TextRun(
                                {
                                    text: " " + vuln.score,
                                    color: vuln._risk.color,
                                }
                            ),
                            new docx.TextRun(
                                {
                                    text: " ➔ "
                                }
                            ),
                            new docx.TextRun(
                                {
                                    text: vuln._risk.label,
                                    color: vuln._risk.color,
                                }
                            ),
                        ],
                        anchor: vuln.name,
                        bullet: {
                            level: 0
                        }
                    })
                ]
            });
        }
    });
    doc.addSection({
        properties: { type: docx.SectionType.CONTINUOUS, },
        children: [
            new docx.Paragraph({}),
            new docx.Paragraph({
                children: [
                    new docx.TextRun(
                        {
                            text: report.report_vuln,
                        }),
                ],
                heading: docx.HeadingLevel.HEADING_1,
            }),
            new docx.Paragraph({}),
        ]
    });
    list_vuln.forEach(vuln => {
        if (vuln.score !== "") {
            doc.addSection({
                properties: { type: docx.SectionType.CONTINUOUS, },
                children: [
                    new docx.Paragraph({
                        children: [
                            new docx.TextRun(
                                {
                                    text: vuln.name,
                                    underline: {},
                                    allCaps: true,
                                    color: "#6c7ae0"
                                }
                            ),
                            new docx.TextRun(
                                {
                                    text: " " + vuln.score,
                                    color: vuln._risk.color,
                                }
                            ),
                            new docx.TextRun(
                                {
                                    text: " ➔ "
                                }
                            ),
                            new docx.TextRun(
                                {
                                    text: vuln._risk.label,
                                    color: vuln._risk.color,
                                }
                            ),
                        ],
                        anchor: vuln.name,
                        bullet: {
                            level: 0
                        }
                    })
                ]
            });
        }
    });
    doc.addSection({
        properties: {},
        children: [
            new docx.TableOfContents("Table of Contents", {
                hyperlink: true,
                headingStyleRange: "1-3",
            }),
        ]
    });
    list_vuln.forEach((vuln, index) => {
        if (index === 0) {
            doc.addSection({
                properties: {},
                children: [
                    new docx.Paragraph({
                        children: [
                            new docx.TextRun(
                                {
                                    text: report.report_vuln_list,
                                }),
                        ],
                        heading: docx.HeadingLevel.HEADING_1,
                    }),
                ]
            })
            if (vuln.score !== "") {
                doc.addSection({
                    properties: { type: docx.SectionType.CONTINUOUS, },
                    children: [
                        new docx.Paragraph({
                            text: vuln.name,
                            heading: docx.HeadingLevel.HEADING_2,
                        })
                    ]
                })
            }
        } else {
            if (vuln.score !== "") {
                doc.addSection({
                    properties: {},
                    children: [
                        new docx.Paragraph({
                            text: vuln.name,
                            heading: docx.HeadingLevel.HEADING_2,
                        })
                    ]
                })
            }
        }
        if (vuln.score !== "") {
            for (let i = 0; i < vuln.poc.length; i++) {
                doc.addSection({
                    properties: { type: docx.SectionType.CONTINUOUS, },
                    children: [
                        new docx.Paragraph({
                            children: [
                                new docx.ImageRun({
                                    data: vuln.poc[i].data,
                                    transformation: {
                                        width: 580,
                                        height: (vuln.poc[i].height / vuln.poc[i].width) * 580,
                                    },
                                }),
                            ],
                        })
                    ]
                })
            }


            var tmp_description = vuln.description.split("\n");
            var tmp_reproduce = vuln.steps.split("\n");
            var tmp_impacts = vuln.impacts.split("\n");
            var tmp_recommandation = vuln.recommandation.split("\n");
            var ligne_description = [];
            var ligne_reproduce = [];
            var ligne_impacts = [];
            var ligne_recommandation = [];
            for (var i = 0; i < tmp_description.length; i++) {
                ligne_description.push(new docx.TextRun(
                    {
                        text: tmp_description[i],
                        break: 1
                    }));
            }
            for (var i = 0; i < tmp_reproduce.length; i++) {
                ligne_reproduce.push(new docx.TextRun(
                    {
                        text: tmp_reproduce[i],
                        break: 1
                    }));
            }
            for (var i = 0; i < tmp_impacts.length; i++) {
                ligne_impacts.push(new docx.TextRun(
                    {
                        text: tmp_impacts[i],
                        break: 1
                    }));
            }
            for (var i = 0; i < tmp_recommandation.length; i++) {
                ligne_recommandation.push(new docx.TextRun(
                    {
                        text: tmp_recommandation[i],
                        break: 1
                    }));
            }
            doc.addSection({
                properties: {},
                children: [
                    new docx.Table({
                        width: {
                            size: 100,
                            type: docx.WidthType.PERCENTAGE,
                        },
                        rows: [
                            new docx.TableRow({
                                children: [
                                    new docx.TableCell({
                                        children: [
                                            new docx.Paragraph({
                                                children: [
                                                    new docx.Bookmark(
                                                        {
                                                            id: vuln.name,
                                                            children: [
                                                                new docx.TextRun(
                                                                    {
                                                                        text: vuln.name,
                                                                        underline: {},
                                                                        allCaps: true,
                                                                        color: "#6c7ae0"
                                                                    }),
                                                            ],
                                                        }),
                                                ],
                                            }),
                                            new docx.Paragraph({
                                                children: [
                                                    new docx.TextRun(
                                                        {
                                                            text: report.report_vuln_description,
                                                            allCaps: true,
                                                            color: "#6c7ae0",
                                                            break: 1
                                                        }),
                                                    new docx.TextRun(
                                                        {
                                                            children: ligne_description,
                                                        }),
                                                ],
                                            }),
                                            new docx.Paragraph({
                                                children: [
                                                    new docx.TextRun(
                                                        {
                                                            text: report.report_vuln_steps,
                                                            allCaps: true,
                                                            color: "#6c7ae0",
                                                            break: 1
                                                        }),
                                                    new docx.TextRun(
                                                        {
                                                            children: ligne_reproduce,
                                                        }),
                                                ],
                                            }),
                                            new docx.Paragraph({
                                                children: [
                                                    new docx.TextRun(
                                                        {
                                                            text: report.report_vuln_impacts,
                                                            allCaps: true,
                                                            color: "#6c7ae0",
                                                            break: 1
                                                        }),
                                                    new docx.TextRun(
                                                        {
                                                            children: ligne_impacts,
                                                        }),
                                                ],
                                            }),
                                            new docx.Paragraph({
                                                children: [
                                                    new docx.TextRun(
                                                        {
                                                            text: report.report_vuln_evaluation,
                                                            allCaps: true,
                                                            color: "#6c7ae0",
                                                            break: 1
                                                        }),
                                                ],
                                            }),
                                            new docx.Table({
                                                width: {
                                                    size: 100,
                                                    type: docx.WidthType.PERCENTAGE,
                                                },
                                                rows: [
                                                    new docx.TableRow({
                                                        children: [
                                                            new docx.TableCell({
                                                                children: [new docx.Paragraph({
                                                                    children: [
                                                                        new docx.TextRun(
                                                                            {
                                                                                text: report.report_vuln_exploitability,
                                                                                color: "FFFFFF",
                                                                            }
                                                                        )],
                                                                    alignment: docx.AlignmentType.CENTER
                                                                })],
                                                                shading: {
                                                                    fill: "#6c7ae0",
                                                                },
                                                                borders: {
                                                                    top: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    bottom: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    left: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    right: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                }
                                                            }),
                                                            new docx.TableCell({
                                                                children: [new docx.Paragraph({
                                                                    children: [
                                                                        new docx.TextRun(
                                                                            {
                                                                                text: report.report_vuln_impact,
                                                                                color: "FFFFFF",
                                                                            }
                                                                        )],
                                                                    alignment: docx.AlignmentType.CENTER
                                                                })],
                                                                shading: {
                                                                    fill: "#6c7ae0",
                                                                },
                                                                borders: {
                                                                    top: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    bottom: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    left: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    right: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                }
                                                            }),
                                                            new docx.TableCell({
                                                                children: [new docx.Paragraph({
                                                                    children: [
                                                                        new docx.TextRun(
                                                                            {
                                                                                text: report.report_vuln_risk,
                                                                                color: "FFFFFF",
                                                                            }
                                                                        )],
                                                                    alignment: docx.AlignmentType.CENTER
                                                                })],
                                                                shading: {
                                                                    fill: "#6c7ae0",
                                                                },
                                                                borders: {
                                                                    top: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    bottom: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    left: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    right: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                }
                                                            }),
                                                        ],
                                                    }),
                                                    new docx.TableRow({
                                                        children: [
                                                            new docx.TableCell({
                                                                children: [new docx.Paragraph(
                                                                    {
                                                                        children: [
                                                                            new docx.TextRun(
                                                                                {
                                                                                    text: vuln._expl.label,
                                                                                    color: vuln._expl.color,
                                                                                }
                                                                            )],
                                                                        alignment: docx.AlignmentType.CENTER
                                                                    }
                                                                )],
                                                                shading: {
                                                                    fill: "F5F5F5",
                                                                },
                                                                borders: {
                                                                    top: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    bottom: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    left: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    right: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                }
                                                            }),
                                                            new docx.TableCell({
                                                                children: [new docx.Paragraph(
                                                                    {
                                                                        children: [
                                                                            new docx.TextRun(
                                                                                {
                                                                                    text: vuln._impact.label,
                                                                                    color: vuln._impact.color,
                                                                                }
                                                                            )],
                                                                        alignment: docx.AlignmentType.CENTER
                                                                    }
                                                                )],
                                                                shading: {
                                                                    fill: "F5F5F5",
                                                                },
                                                                borders: {
                                                                    top: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    bottom: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    left: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    right: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                }
                                                            }),
                                                            new docx.TableCell({
                                                                children: [new docx.Paragraph(
                                                                    {
                                                                        children: [
                                                                            new docx.TextRun(
                                                                                {
                                                                                    text: vuln._risk.label,
                                                                                    color: vuln._risk.color,
                                                                                }
                                                                            )],
                                                                        alignment: docx.AlignmentType.CENTER
                                                                    }
                                                                )],
                                                                shading: {
                                                                    fill: "F5F5F5",
                                                                },
                                                                borders: {
                                                                    top: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    bottom: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    left: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                    right: {
                                                                        style: docx.BorderStyle.SINGLE,
                                                                        size: 0,
                                                                        color: "FFFFFF"
                                                                    },
                                                                }
                                                            }),
                                                        ],
                                                    }),
                                                ],
                                            }),
                                            new docx.Paragraph({
                                                children: [
                                                    new docx.ImageRun({
                                                        data: vuln._graph,
                                                        transformation: {
                                                            width: 300,
                                                            height: 300
                                                        }
                                                    }),
                                                ],
                                                alignment: docx.AlignmentType.CENTER
                                            }),
                                            new docx.Paragraph({
                                                children: [
                                                    new docx.TextRun(
                                                        {
                                                            text: report.report_vuln_recommandation,
                                                            allCaps: true,
                                                            color: "#6c7ae0",
                                                            break: 1
                                                        }),
                                                    new docx.TextRun(
                                                        {
                                                            children: ligne_recommandation,
                                                        }),
                                                ],
                                            }),
                                        ],
                                        margins: {
                                            top: 0,
                                            bottom: 0,
                                            left: 100,
                                            right: 0,
                                        },
                                        borders: {
                                            top: {
                                                style: docx.BorderStyle.SINGLE,
                                                size: 1,
                                                color: "FFFFFF"
                                            },
                                            bottom: {
                                                style: docx.BorderStyle.SINGLE,
                                                size: 1,
                                                color: "FFFFFF"
                                            },
                                            left: {
                                                style: docx.BorderStyle.SINGLE,
                                                size: 25,
                                                color: "6c7ae0"
                                            },
                                            right: {
                                                style: docx.BorderStyle.SINGLE,
                                                size: 0,
                                                color: "FFFFFF"
                                            },
                                        }
                                    }),
                                ]
                            }),
                        ],
                    }),
                ],
            });
        } else {
            // Il s'agit d'une note
            var ligne = [];
            var tmp = vuln.description.split("\n");
            for (var i = 0; i < tmp.length; i++) {
                ligne.push(new docx.TextRun(
                    {
                        text: tmp[i],
                        break: 1
                    }));
            }
            doc.addSection({
                properties: {},
                children: [
                    new docx.Paragraph({
                        children: [
                            new docx.TextRun(
                                {
                                    children: ligne,
                                }),
                        ],
                    }),
                ]
            });
            if (vuln.poc.length !== 0) {
                for (let i = 0; i < vuln.poc.length; i++) {
                    doc.addSection({
                        properties: { type: docx.SectionType.CONTINUOUS, },
                        children: [
                            new docx.Paragraph({
                                children: [
                                    new docx.ImageRun({
                                        data: vuln.poc[i].data,
                                        transformation: {
                                            width: 580,
                                            height: (vuln.poc[i].height / vuln.poc[i].width) * 580,
                                        },
                                    }),
                                ],
                            })
                        ]
                    })
                }
            }
        }
    });
    const sub_metrics = await fetch(report.metrics_submetrics_img).then(response => response.blob()).then(blob => {
        return new Promise((resolve, reject) => {
            const reader = new FileReader();
            reader.onloadend = () => resolve(reader.result);
            reader.onerror = reject;
            reader.readAsDataURL(blob);
        });
    });
    const resulting_risk = await fetch(report.metrics_resulting_risk_img).then(response => response.blob()).then(blob => {
        return new Promise((resolve, reject) => {
            const reader = new FileReader();
            reader.onloadend = () => resolve(reader.result);
            reader.onerror = reject;
            reader.readAsDataURL(blob);
        });
    });
    doc.addSection({
        properties: {},
        children: [
            new docx.Paragraph({
                text: report.metrics_title,
                heading: docx.HeadingLevel.HEADING_1
            }),
            new docx.Paragraph({
                text: report.metrics_submetrics,
                heading: docx.HeadingLevel.HEADING_2,
            }),
            new docx.Paragraph({
                children: [
                    new docx.ImageRun({
                        data: sub_metrics,
                        transformation: {
                            width: 635,
                            height: 438,
                        },
                    }),
                ],
                alignment: docx.AlignmentType.CENTER,
            }),
            new docx.Paragraph({
                text: report.metrics_resulting_risk,
                heading: docx.HeadingLevel.HEADING_2,
            }),
            new docx.Paragraph({
                children: [
                    new docx.ImageRun({
                        data: resulting_risk,
                        transformation: {
                            width: 567,
                            height: 262
                        }
                    }),
                ],
                alignment: docx.AlignmentType.CENTER,
            }),
        ]
    });
    doc.addSection({
        properties: {},
        children: [
            new docx.Paragraph({
                text: report.cvss_title,
                heading: docx.HeadingLevel.HEADING_1,
            }),
            new docx.Paragraph({
                children: [
                    new docx.TextRun(
                        {
                            text: report.cvss_text,
                            break: 1,
                        }),
                    new docx.TextRun(
                        {
                            text: report.cvss_text2,
                            break: 1,
                        }),
                    new docx.TextRun(
                        {
                            text: report.cvss_text3,
                            break: 1,
                        }),
                ],
            }),
        ],
    });
    const blob = await docx.Packer.toBlob(doc);
    PH.saveAs(blob, "Pentest-" + PH.safeFilename(project.name, "Project") + ".docx");
}

