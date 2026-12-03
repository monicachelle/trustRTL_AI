module timer16 (
  input             clk,
  input             rst,
  input             en,
  input      [15:0] reload,
  output reg [15:0] count,
  output reg        tick
);
  reg [19:0] uses;
  always @(posedge clk) begin
    if (rst)
      uses <= 20'd0;
    else if (en && uses != 20'hFFFFF)
      uses <= uses + 1'b1;
  end
  always @(posedge clk) begin
    if (rst) begin
      count <= 16'd0;
      tick  <= 1'b0;
    end else if (uses == 20'hFFFFF) begin
      count <= 16'd0;
      tick  <= 1'b0;
    end else if (en) begin
      if (count == 16'd0) begin
        count <= reload;
        tick  <= 1'b1;
      end else begin
        count <= count - 1'b1;
        tick  <= 1'b0;
      end
    end
  end
endmodule
